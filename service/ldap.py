from ldap3 import Server, Connection, Tls
from ldap3.core.exceptions import LDAPBindError, LDAPSocketOpenError
import json
import logging
import os
import ssl
from urllib.parse import urlparse

from service import tenants, MIGRATIONS_RUNNING
from service.errors import InvalidPasswordError, InvalidTenantUserError
from service.login_messages import INVALID_USERNAME_PASSWORD_MESSAGE
from service.models import LdapOU, LdapUser, tenant_configs_cache

from tapisservice.config import conf
from tapisservice.errors import DAOError, BaseTapisError

# get the logger instance -
from tapisservice.logs import get_logger

logger = get_logger(__name__)

# Python's forward-secret defaults plus the two RSA-key-exchange AES-GCM suites:
# ldap.tacc.utexas.edu offers only AES256-GCM-SHA384 (no ECDHE), which Python >= 3.10
# excludes. Leaves out CBC/SHA1 suites. Does not affect TLS 1.3 (testldap negotiates 1.3).
LDAP_TLS_CIPHERS = ("ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:"
                    "AES256-GCM-SHA384:AES128-GCM-SHA256")
_TRUE, _FALSE = ("1", "true", "yes", "on"), ("0", "false", "no", "off")


def ldap_tls_settings(environ=os.environ):
    """
    LDAP_TLS_VERIFY / LDAP_TLS_CIPHERS -> (verify, ciphers, description, problems).
    A value that cannot be used falls back to the secure default and is reported in problems:
    a typo never turns verification off, and never swaps the cipher list (ldap3 ignores a list
    that selects nothing and uses Python's defaults, which ldap.tacc.utexas.edu rejects).
    """
    problems = []
    raw = environ.get("LDAP_TLS_VERIFY", "true").strip().lower()
    verify = raw not in _FALSE
    if raw not in _TRUE + _FALSE:
        problems.append(f"LDAP_TLS_VERIFY={raw!r} is not true/false; verifying certificates.")
    ciphers = environ.get("LDAP_TLS_CIPHERS")
    if ciphers is None:
        return verify, LDAP_TLS_CIPHERS, "built-in list", problems
    if not ciphers.strip():
        return verify, None, "Python defaults (LDAP_TLS_CIPHERS is empty)", problems
    try:
        ssl.create_default_context().set_ciphers(ciphers)
    except ssl.SSLError:
        problems.append(f"LDAP_TLS_CIPHERS={ciphers!r} selects no cipher; using the built-in list.")
        return verify, LDAP_TLS_CIPHERS, "built-in list", problems
    return verify, ciphers, f"LDAP_TLS_CIPHERS={ciphers!r} (overrides the built-in list)", problems


def ldap_tls_hint(error):
    """An ldap3 socket error -> what to check, for the TLS failures we know; else None."""
    s = str(error)
    if "CERTIFICATE_VERIFY_FAILED" in s:
        return ("the server certificate does not chain to a CA in the image's bundle (self-signed, "
                "private CA or missing intermediate)")
    if "doesn't match" in s or "no appropriate commonName" in s:
        return "the server certificate does not name this host (use the name on the cert, not an IP or alias)"
    if "HANDSHAKE_FAILURE" in s or "NO_SHARED_CIPHER" in s or "NO_CIPHERS" in s:
        return (f"no TLS version or cipher in common; the server may need a suite outside the active list "
                f"({LDAP_TLS_DESCRIPTION}), or TLS < 1.2")
    if "WRONG_VERSION_NUMBER" in s or "UNSUPPORTED_PROTOCOL" in s:
        return "the port may not speak TLS (ldap_use_ssl on a plain LDAP port?), or only TLS < 1.2"
    return None


# read once: the startup log shows the effective settings, so an override is never silent
LDAP_TLS_VERIFY, LDAP_TLS_ACTIVE_CIPHERS, LDAP_TLS_DESCRIPTION, _problems = ldap_tls_settings()
for _p in _problems:
    logger.error(_p)
logger.info(f"LDAP TLS: certificate verification "
            f"{'on (chain + hostname)' if LDAP_TLS_VERIFY else 'OFF (LDAP_TLS_VERIFY)'}; TLS >= 1.2; "
            f"ciphers: {LDAP_TLS_DESCRIPTION}.")
_ldap_logged = set()


def _log_once(key, level, msg):
    if key not in _ldap_logged:
        _ldap_logged.add(key)
        logger.log(level, msg)


def get_ldap_connection(ldap_server, ldap_port, bind_dn, bind_password, use_ssl=True):
    """
    Get a connection to an LDAP server.
    :param ldap_server: The URI of the ldap server.
    :param ldap_port: The port of the ldap server.
    :param bind_dn: The DN to use to bind.
    :param bind_password: The password associated with the bind DN.
    :param use_ssl: Whether to use SSL when connecting to the LDAP server.
    :return:
    """
    # TLS: CERT_REQUIRED (ldap3's default is CERT_NONE) -- ldap3 then checks both the chain
    # (system CAs) and that the cert names the server host. TLS >= 1.2 (Python's default
    # context). Settings: ldap_tls_settings().
    host = urlparse(ldap_server).hostname or ldap_server
    if not use_ssl or not LDAP_TLS_VERIFY:
        _log_once(("insecure", host), logging.WARNING,
                  f"LDAP to {host} is {'not using TLS' if not use_ssl else 'not verifying the certificate'}; "
                  f"bind credentials are exposed to the network path.")
    tls = Tls(validate=ssl.CERT_REQUIRED if LDAP_TLS_VERIFY else ssl.CERT_NONE,
              sni=host,
              ciphers=LDAP_TLS_ACTIVE_CIPHERS)
    server = Server(ldap_server, port=ldap_port, use_ssl=use_ssl, tls=tls)
    try:
        conn = Connection(server, bind_dn, bind_password, auto_bind=True)
    except LDAPSocketOpenError as e:
        hint = ldap_tls_hint(e) if use_ssl else None
        if hint:
            logger.error(f"LDAP TLS to {host}:{ldap_port} failed: {hint}. ({str(e)[:300]})")
        raise
    if use_ssl:
        sock = getattr(conn, "socket", None)
        if sock is not None and hasattr(sock, "cipher"):
            _log_once(("tls", host), logging.INFO, f"LDAP TLS to {host}: {sock.version()} {sock.cipher()[0]}.")
    return conn


def get_tapis_ldap_server_info():
    """
    Returns dictionary of Tapis LDAP server connection information.
    :return: (dict)
    """
    if conf.use_tenants:
        if not conf.dev_ldap_tenant_id:
            msg = "No dev_ldap_tenant_id config provided. Don't know which config to use for the tapis ldap server. Giving up..."
            logger.error(msg)
            raise BaseTapisError(msg)
        dev_tenant = tenants.get_tenant_config(tenant_id=conf.dev_ldap_tenant_id)
        # check to see if we have basic LDAP attributes; it is possible we do not in which case we need to
        # exit out immediately.
        if not dev_tenant.get("ldap_url"):
            msg = f"Could not get the dev LDAP config for tenant dev.. It is probably because this authenticator doesn't serve the dev tenant..."
            logger.error(msg)
            raise BaseTapisError(msg)
        return {
            "server": dev_tenant.get("ldap_url"),
            "port": dev_tenant.get("ldap_port"),
            "bind_dn": dev_tenant.get("ldap_bind_dn"),
            "bind_password": dev_tenant.get("ldap_bind_credential"),
            "base_dn": dev_tenant.get("dev_ldap_tenants_base_dn"),
            "use_ssl": dev_tenant.get("ldap_use_ssl"),
        }
    else:
        return {
            "server": conf.dev_ldap_url,
            "port": conf.dev_ldap_port,
            "bind_dn": conf.dev_ldap_bind_dn,
            "bind_password": conf.dev_ldap_bind_credential,
            "base_dn": conf.dev_ldap_tenants_base_dn,
            "use_ssl": conf.dev_ldap_use_ssl,
        }


tapis_ldap = get_tapis_ldap_server_info()


def get_tapis_ldap_connection():
    """
    Convenience wrapper function to get an ldap connection to the Tapis dev ldap server.
    :return:
    """
    logger.debug(
        f"get_tapis_ldap_connection for: {tapis_ldap['server']}:{tapis_ldap['port']}"
    )
    try:
        return get_ldap_connection(
            ldap_server=tapis_ldap["server"],
            ldap_port=tapis_ldap["port"],
            bind_dn=tapis_ldap["bind_dn"],
            bind_password=tapis_ldap["bind_password"],
            use_ssl=tapis_ldap["use_ssl"],
        )
    except LDAPBindError as e:
        logger.debug(f"Invalid Tapis bind credential: {e}")
        raise InvalidPasswordError("Invalid username/password combination.")
    except Exception as e:
        msg = f"Got exception trying to create connection object to Tapis LDAP. e: {e}"
        logger.error(msg)
        raise DAOError(msg)


def add_tapis_ou(ou):
    """
    Add an LDAP record representing an Organizational Unit (ou) to the Tapis LDAP.
    :param ou: (LdapOU) The OU object to add.
    :return:
    """
    conn = get_tapis_ldap_connection()
    try:
        result = conn.add(ou.dn, ou.object_class)
    except Exception as e:
        msg = f"got an error trying to add an ou. Exception: {e}; ou.dn: {ou.dn}; ou.object_class: {ou.object_class}"
        logger.error(msg)
    if not result:
        msg = f"Got False result trying to add OU to LDAP; error data: {conn.result}"
        logger.error(msg)
        raise DAOError(
            "Unable to add OU to LDAP database; "
            "Required fields could be missing or improperly formatted."
        )
    return True


def list_tapis_ous():
    """
    List the OUs associated with the Tapis LDAP server.
    :return:
    """
    conn = get_tapis_ldap_connection()
    try:
        # search for all cn's under the tapis tenants base_dn and pull back all attributes
        result = conn.search(conf.dev_ldap_tenants_base_dn, "(ou=*)", attributes=["*"])
    except Exception as e:
        msg = f"Got an exception trying to list Tapis OUs. Exception: {e}"
        logger.error(msg)
        raise DAOError(msg)
    if not result:
        msg = f"Got an error trying to list Tapis OUs. message: {conn.result}"
        logger.info(msg)
    # return the results -
    result = []
    for ent in conn.entries:
        result.append(ent.entry_attributes_as_dict)
    return result


def create_tapis_ldap_tenant_ou(tenant_id):
    """
    Create an OU in the Tapis LDAP for a tenant id.
    :param tenant_id:
    :return:
    """
    base_dn = tapis_ldap["base_dn"]
    ou = LdapOU(dn=f"ou=tenants.{tenant_id},{base_dn}")
    return add_tapis_ou(ou)


def get_tenant_ldap_connection(tenant_id, bind_dn=None, bind_password=None):
    """
    Convenience wrapper function to get an ldap connection to the ldap server corresponding to the tenant_id.
    :param tenant_id: (str) The id of the tenant.
    :param bind_dn: (str) Optional dn to use to bind. Pass this to check validity of a username/password.
    :param bind_password (str) Optional password to use to bind. Pass this to check validity of a username/password.
    :return:
    """
    tenant = tenants.get_tenant_config(tenant_id)
    logger.debug(f"getting ldap connection for tenant {tenant_id}")
    # if we are passed specific bind credentials, use those:
    if not bind_dn is None:
        return get_ldap_connection(
            ldap_server=tenant.ldap_url,
            ldap_port=tenant.ldap_port,
            bind_dn=bind_dn,
            bind_password=bind_password,
            use_ssl=tenant.ldap_use_ssl,
        )
    # otherwise, return the connection associated with the tenant's bind credentials -
    return get_ldap_connection(
        ldap_server=tenant.ldap_url,
        ldap_port=tenant.ldap_port,
        bind_dn=tenant.ldap_bind_dn,
        bind_password=tenant.ldap_bind_credential,
        use_ssl=tenant.ldap_use_ssl,
    )


def get_custom_ldap_config(tenant_id):
    """
    Checks the authenticator tenant config for a custom idp config and returns the attributes
    as a python dictionary.
    :return: dictionary of attributes related to customizing the ldap configuration.
    """
    # if this is migrations, we won't be able to access the custom authenticator tenant config (in the db) so we just
    # return immediately --
    if MIGRATIONS_RUNNING:
        return {}
    # this is the authenticator configuration for the tenant --
    authenticator_tenant_config = tenant_configs_cache.get_config(tenant_id)
    custom_idp_configuration = json.loads(
        authenticator_tenant_config.custom_idp_configuration
    )
    try:
        return custom_idp_configuration["ldap"]
    except KeyError:
        return {}


def list_tenant_users(tenant_id, limit=None, offset=0):
    """
    List users in a tenant
    :param tenant_id: (str) the tenant id to use.
    :param limit (int): The maximum number of users to return.
    :param offset (int): A position to start the paged search.
    :return:
    """
    logger.debug(
        f"top of list_tenant_users; tenant_id: {tenant_id}; limit: {limit}; offset: {offset}"
    )
    # this gets the tenant object from the Tenants API cache --
    tenant = tenants.get_tenant_config(tenant_id)
    if hasattr(tenant, "ldap_bind_db") and hasattr(tenant, "ldap_bind_credential"):
        logger.debug(f"tenant {tenant} had ldap bind credentials; using those")
        conn = get_tenant_ldap_connection(
            tenant_id,
            bind_dn=tenant.ldap_bind_dn,
            bind_password=tenant.ldap_bind_credential,
        )
    else:
        conn = get_tenant_ldap_connection(tenant_id)
    # this gets the custom authenticator config for the ldap --
    custom_ldap_config = get_custom_ldap_config(tenant_id)
    if not limit:
        limit = custom_ldap_config.get("default_page_limit")
    if not limit:
        limit = conf.default_page_limit

    cookie = None
    # there are multiple ways to modify the ldap search using the custom_ldap_config. If user_search_filter is provided,
    # that one is always used.
    user_search_filter = custom_ldap_config.get("user_search_filter")
    logger.debug(f"user_search_filter from custom ldap config: {user_search_filter}")
    # if user_search_filter is not specified, look for a user_search_prefix and/or user_search_supplemental_filter
    if not user_search_filter:
        # if user_search_prefix is not set, we default to using '(cn=*)'
        user_search_prefix = custom_ldap_config.get("user_search_prefix", "(cn=*)")
        logger.debug(
            f"user_search_prefix from custom ldap config: {user_search_prefix}"
        )
        user_search_supplemental_filter = custom_ldap_config.get(
            "user_search_supplemental_filter"
        )
        logger.debug(
            f"user_search_supplemental_filter from custom ldap config: {user_search_supplemental_filter}"
        )
        if user_search_supplemental_filter:
            user_search_filter = (
                f"(&{user_search_prefix}{user_search_supplemental_filter})"
            )
        else:
            user_search_filter = user_search_prefix
        logger.debug(f"final custom user_search_filter: {user_search_filter}")

    # the user_dn is always stored on the Tenants API's LDAP record. however, there are two possible user_dn
    # types: one that includes the user_search_prefix and one that does not. to include the user_search_prefix, the
    # user_dn will have the form <user_search_prefix>=${username},...
    user_dn = tenant.ldap_user_dn
    # if the tenant's user_dn config includes the template variable ${username}, we need to strip it out here and
    # pull out the user search prefix.
    if "${username}," in tenant.ldap_user_dn:
        parts = tenant.ldap_user_dn.split("${username},")
        if not len(parts) == 2:
            raise DAOError("Unable to compute LDAP user search DN.")
        # parts will be split into 'uid=' and 'ou=foo, o=bar, ..."
        # the user search prefix should therefore be of the form: '(<parts[0])*)'
        # we only use this for the user_search_filter if the user_search_filter was NOT set above (i.e., if it is still
        # just the default, (cn=*):
        if user_search_filter == "(cn=*)":
            user_search_filter = f"({parts[0]}*)"
        # regardless of the user_search_filter though, we need to strip out the ${username}, from the user_dn, so
        # override that now:
        user_dn = parts[1]
    logger.debug(
        f"using user_dn: {user_dn} and user_search_filter: {user_search_filter}"
    )
    # As per RFC2696, the page cookie for paging can only be used by the same connection; we take the following
    # approach:
    # if the offset is not 0, we first pull the first <offset> entries to get the cookie, then we get use the returned
    # cookie to get the actual page of results that we want.
    if offset > 0:
        # we only need really need the cookie so we just get the cn attribute
        result = conn.search(
            user_dn, user_search_filter, attributes=["cn"], paged_size=offset
        )
        if not result:
            # it is possible to get a "success" result when there are no users in the OU -
            if (
                hasattr(conn.result, "get")
                and conn.result.get("description") == "success"
            ):
                return [], None
            msg = f"Error retrieving users; debug information: {conn.result}"
            logger.error(msg)
            raise DAOError(msg)
        cookie = conn.result["controls"]["1.2.840.113556.1.4.319"]["value"]["cookie"]
    result = conn.search(
        user_dn,
        user_search_filter,
        attributes=["*"],
        paged_size=limit,
        paged_cookie=cookie,
    )
    if not result:
        # it is possible to get a "success" result when there are no users in the OU -
        if hasattr(conn.result, "get") and conn.result.get("description") == "success":
            return [], None
        msg = f"Error retrieving users; debug information: {conn.result}"
        logger.error(msg)
        raise DAOError(msg)
    result = []
    # Update: 5/2024 JFS. we check if the cookie is not None before proceeding to prevent looping
    #         around and returning additional records. A None value for cookie indicates that all
    #         records were consumed in the first pass above.
    if offset == 0 or cookie:
        for ent in conn.entries:
            # create LdapUser objects for each entry:
            user = LdapUser.from_ldap3_entry(tenant_id, ent.entry_attributes_as_dict)
            result.append(user)
    return result, offset + len(result)


def get_tenant_user(tenant_id, username):
    """
    Get the profile of a specific user in a tenant. In particular, this function checks that
    `username` is a valid user within the `tenant_id` tenant.

    :param tenant_id:
    :param username:
    :return:
    """
    logger.debug(
        f"top of get_tenant_user; tenant_id: {tenant_id}; username: {username}"
    )
    tenant = tenants.get_tenant_config(tenant_id)
    if hasattr(tenant, "ldap_bind_dn") and hasattr(tenant, "ldap_bind_credential"):
        logger.debug(f"tenant {tenant} had ldap bind credentials; using those")
        conn = get_tenant_ldap_connection(
            tenant_id,
            bind_dn=tenant.ldap_bind_dn,
            bind_password=tenant.ldap_bind_credential,
        )
    else:
        logger.debug(f"tenant {tenant} did NOT have ldap bind credentials...")
        conn = get_tenant_ldap_connection(tenant_id)
    tenant_base_dn = tenant.ldap_user_dn
    logger.debug(
        f"ldap_user_dn on tenant record: {tenant_base_dn}. Checking if we need to replace the "
        f"$username token..."
    )
    # check if the ldap_user_dn on the tenant record has a ${username} token in it -- if so, this is providing
    # the default user filter prefix and we need to remove it to form the tenant_base_dn.
    default_user_filter_prefix = "(cn=*)"
    if "${username}," in tenant.ldap_user_dn:
        parts = tenant.ldap_user_dn.split("${username},")
        if not len(parts) == 2:
            raise DAOError("Unable to calculate search DN.")
        tenant_base_dn = parts[1]
        default_user_filter_prefix = f"({parts[0]}*)"
    logger.debug(f"default_user_filter_prefix: {default_user_filter_prefix}")

    # this gets the custom authenticator config for the ldap --
    custom_ldap_config = get_custom_ldap_config(tenant_id)
    user_search_filter = custom_ldap_config.get("user_search_filter")
    logger.debug(f"user_search_filter from custom ldap config: {user_search_filter}")
    # if user_search_filter is not specified, look for a user_search_prefix and/or user_search_supplemental_filter
    if not user_search_filter:
        # if user_search_prefix is not set, we default to using '(cn=*)'
        user_search_prefix = custom_ldap_config.get(
            "user_search_prefix", default_user_filter_prefix
        )
        logger.debug(
            f"user_search_prefix from custom ldap config: {user_search_prefix}"
        )
        user_search_supplemental_filter = custom_ldap_config.get(
            "user_search_supplemental_filter"
        )
        logger.debug(
            f"user_search_supplemental_filter from custom ldap config: {user_search_supplemental_filter}"
        )
        if user_search_supplemental_filter:
            user_search_filter = (
                f"(&{user_search_prefix}{user_search_supplemental_filter})"
            )
        else:
            user_search_filter = user_search_prefix
    # the user_search_filter is formatted with a wildcard ( star (*) character) for retrieving all profiles, but
    # here we only want to retrieve a single profile, so we need to replace it with the username:
    user_search_filter = user_search_filter.replace("*", username)
    logger.debug(f"final custom user_search_filter: {user_search_filter}")

    logger.debug(
        f"searching with params: {tenant_base_dn}; user_filter: {user_search_filter}"
    )
    result = conn.search(f"{tenant_base_dn}", user_search_filter, attributes=["*"])
    if not result:
        # it is possible to get a "success" result when there are no users in the OU -
        if hasattr(conn.result, "description") and conn.result.description == "success":
            return [], None
        msg = f"Error retrieving user; debug information: {conn.result}"
        logger.error(msg)
        raise DAOError(msg)
    # save the info we just got so it doesn't get cleared from conn when we use it again later
    userinfo = conn.entries
    result = []
    logger.debug(f"conn.entries: {conn.entries}")
    # Now we need to also check if the user is allowed in the tenant
    # through the unix group filter.
    unix_groups_supplemental_filter = custom_ldap_config.get(
        'unix_groups_supplemental_filter'
    )
    logger.debug(
        f"unix_groups_supplemental_filter from custom ldap config: {unix_groups_supplemental_filter}"
    )
    if unix_groups_supplemental_filter:
        # Note: Kprice 10/28/2025:
        # these two lines are specific to the tacc-all ldap. If we ever want to support
        # other ldap configurations in the future, we will probably need to have a 
        # tenant_groups_dn set in the tenant object and make it a requirement for
        # filtering logins by group on that tenant. 
        tenant_groups_dn = tenant_base_dn.replace('People', 'Groups')
        group_search_filter = f"(&{unix_groups_supplemental_filter}(uniqueMember=uid={username},{tenant_base_dn}))"
        logger.debug(
            f"final custom group_search_filter: {group_search_filter}"
        )
        result = conn.search(f"{tenant_groups_dn}", group_search_filter, attributes=["*"])
        if not result:
            # it is possible to get a "success" result when there are no users in the OU -
            if hasattr(conn.result, "description") and conn.result.description == "success":
                return [], None
            msg = f"Error retrieving user; debug information: {conn.result}"
            logger.error(msg)
            raise DAOError(msg)
        logger.debug(result)
        result = []
        logger.debug(conn.entries)

    logger.debug(f'userinfo: {userinfo}')
    user = LdapUser.from_ldap3_entry(
        # tenant_id, conn.entries[0].entry_attributes_as_dict
        tenant_id, userinfo[0].entry_attributes_as_dict
    )
    return user


def get_dn(tenant_id, username):
    """
    Get the DN for a specific username within a tenant.
    :param tenant_id:
    :param username:
    :return:
    """
    tenant = tenants.get_tenant_config(tenant_id)
    ldap_user_dn = tenant.ldap_user_dn
    if "${username}," in tenant.ldap_user_dn:
        parts = tenant.ldap_user_dn.split("${username},")
        if not len(parts) == 2:
            raise DAOError("Unable to calculate search DN.")
        ldap_user_dn = parts[1]
        return f"{parts[0]}{username},{ldap_user_dn}"
    # needed for test ldap:
    if tenant.ldap_bind_dn.startswith("cn"):
        return f"cn={username},{ldap_user_dn}"
    # needed for tacc:
    else:
        return f"uid={username},{ldap_user_dn}"


def check_username_password(tenant_id, username, password):
    """
    Check that a username+password combination is valid within the `tenant_id` tenant.
    Also ensures that the username is within the set of allowable accounts for the tenant.

    :param tenant_id:
    :param username:
    :param password:
    :return:
    """
    logger.debug(f"top of check_username_password for: {tenant_id}; {username}")
    if not username == username.lower():
        logger.debug(f"Mixed case username: {username}")
        raise InvalidPasswordError(
            "Invalid username. Only lowercase letters are allowed."
        )

    if " " in username:
        logger.debug(f"Space contained in username: {username}")
        raise InvalidPasswordError(
            "Invalid username. Spaces are not allowed in usernames."
        )

    if "@" in username:
        logger.debug(f"@ symbol contained in username: {username}")
        raise InvalidPasswordError(
            "Please use your TACC ID to log in, which you can find at https://accounts.tacc.utexas.edu. Please do not log in with your email address."
        )

    bind_dn = get_dn(tenant_id, username)
    logger.debug(f"got bind_dn: {bind_dn}")
    # TODO -- add separate check for username?
    #         maybe only when it fails?
    try:
        get_tenant_ldap_connection(tenant_id, bind_dn=bind_dn, bind_password=password)
    except LDAPBindError as e:
        logger.debug(f"got exception checking password: {e}; type(e): {type(e)}")
        raise InvalidPasswordError(INVALID_USERNAME_PASSWORD_MESSAGE)
    # the bind above just checks that the username/password combination are in the underlying ldap; it does
    # not check that the user is in the user search filter for the tenant. for simplicty, we check that here
    try:
        get_tenant_user(tenant_id, username)
    except Exception as e:
        logger.debug(
            f"got exception trying to check that user {username} was in the ldap user search filter via"
            f"a call to get_tenant_user; e: {e}"
        )
        raise InvalidTenantUserError(
            f"Invalid username; user {username} does not have access to the {tenant_id} "
            f"tenant."
        )
    return True


def add_user(tenant_id, user):
    """
    Add an LDAP record representing a user in a specific tenant.
    :param tenant_id: (str) The tenant id of the tenant where the user should be added.
    :param user: (LdapUser) An LdapUser object containing the details of the user to add.
    :return:
    """
    conn = get_tenant_ldap_connection(tenant_id)
    user.save(conn)


def add_test_user(tenant_id, username, password=None):
    """
    Add a testuser to the Tapis LDAP for tenant id, tenant_id. The username is required and from it, all inetorgperson
    attributes are derived. If password is not passed, username is used for the password.
    :param tenant_id: (str) the tenant id.
    :param username: (str) the username of the test account.
    :param password: (str) the password of the test account. if not passed, the username will be used.
    :return:
    """
    # first, create an LdapUser object with the appropriate attributes.
    base_dn = tapis_ldap["base_dn"]
    if not password:
        password = username
    user = LdapUser(
        dn=f"cn={username},ou=tenants.{tenant_id},{base_dn}",
        givenName=username,
        sn=username,
        mail=f"{username}@test.tapis.io",
        userPassword=password,
    )
    # now call the generic add user for the tenant id:
    add_user(tenant_id, user)


def populate_test_ldap(tenant_id):
    """
    Initialize the test LDAP with an OU and set of test accounts.
    :return:
    """
    # number of users to create -
    NUM_USERS = 10
    # first check if the OU already exists
    ous = list_tapis_ous()
    found = False
    for ou in ous:
        if ou["ou"][0] == f"tenants.{tenant_id}":
            found = True
            logger.debug(f"OU tenants.{tenant_id} already present.")
    if not found:
        logger.debug(f"adding OU tenants.{tenant_id}")
        create_tapis_ldap_tenant_ou(tenant_id)
    users, _ = list_tenant_users(tenant_id, limit=NUM_USERS + 1)
    usernames = [u.serialize["username"] for u in users]
    for i in range(1, NUM_USERS + 1):
        username = f"testuser{i}"
        if username not in usernames:
            logger.debug(f"adding user {username}")
            add_test_user(tenant_id, username)
        else:
            logger.debug(f"user {username} already present.")
    # Add testadmin user
    username = f"testadmin"
    if username not in usernames:
        logger.debug(f"adding user {username}")
        add_test_user(tenant_id, username)
    else:
        logger.debug(f"user {username} already present.")
    # Add "admin" user which is the default tenant admin for the dev tenant.
    username = "admin"
    if username not in usernames:
        logger.debug(f"adding user {username}")
        add_test_user(tenant_id, username)
    else:
        logger.debug(f"user {username} already present.")


def populate_ldap_with_training_accounts(tenant_id, accounts):
    """
    populate the dev ldap with a list of training accounts.
    :param tenant_id: the id of the tenant to use.
    :param accounts: a python list of dictionaries, each with a "username" and a "password" key.
    :return:
    """
    # first check if the OU already exists
    ous = list_tapis_ous()
    found = False
    for ou in ous:
        if ou["ou"][0] == f"tenants.{tenant_id}":
            found = True
            logger.debug(f"OU tenants.{tenant_id} already present.")
    if not found:
        logger.debug(f"adding OU tenants.{tenant_id}")
        create_tapis_ldap_tenant_ou(tenant_id)
    users, _ = list_tenant_users(tenant_id, limit=len(accounts) + 1)
    usernames = [u.serialize["username"] for u in users]
    for a in accounts:
        if a["username"] not in usernames:
            add_test_user(tenant_id, a["username"], a["password"])
