# image: tapis/authenticator
# FLASKBASE_TAG=latest: a locally built flaskbase (tapipy-tapisservice: make build-flask-local)
ARG FLASKBASE_TAG=26.4.0
FROM tapis/flaskbase:${FLASKBASE_TAG}

COPY requirements.txt /home/tapis/requirements.txt
RUN pip install -r /home/tapis/requirements.txt

# give tapis permissions to write to tapipy -- this is important if you want tapipy to download more
# recent specs.
RUN chmod -R a+w "$(python -c "import os, tapipy; print(os.path.dirname(tapipy.__file__))")"

COPY configschema.json /home/tapis/configschema.json
COPY config-local.json /home/tapis/config.json

COPY service /home/tapis/service

RUN chown -R tapis:tapis /home/tapis
USER tapis
