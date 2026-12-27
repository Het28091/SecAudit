FROM postgres:18.6-alpine@sha256:9ba53c7d41ea093baf5c1ba635ba5434c4f979880527d49bb7d9237d3193085b AS database
# The only gosu call drops to postgres and execs the original entry point.
RUN apk add --no-cache --upgrade su-exec=0.3-r0 busybox=1.37.0-r35 \
    busybox-binsh=1.37.0-r35 ssl_client=1.37.0-r35 krb5-libs=1.22.5-r0 \
    libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 libxml2=2.13.9-r5 libxslt=1.1.43-r4 \
 && grep -q 'exec gosu postgres ' /usr/local/bin/docker-entrypoint.sh \
 && sed -i 's/exec gosu postgres /exec su-exec postgres /' /usr/local/bin/docker-entrypoint.sh \
 && rm /usr/local/bin/gosu && su-exec postgres id

FROM valkey/valkey:9.1.2-alpine@sha256:48332870af354a799964c0012ae1194a0bf2bf894eb508f945810596dc2d8d11 AS broker
RUN apk add --no-cache --upgrade busybox=1.37.0-r35 busybox-binsh=1.37.0-r35 \
    ssl_client=1.37.0-r35 libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 \
    openssl=3.5.10-r0 musl=1.2.6-r3 musl-utils=1.2.6-r3 zlib=1.4-r0

FROM defectdojo/defectdojo-django:3.6.200@sha256:1bc43c5dde4f12cce684d727803ac454acf4e51e018d80777cf2715cd820dd89 AS dojo
USER 0
# Remove pip's private copies of msgpack, urllib3 and setuptools after validation.
RUN python -m pip check && python -m pip uninstall -y pip \
 && rm /usr/local/lib/python3.14/ensurepip/_bundled/pip-*.whl \
 && python -c "import importlib.util; assert importlib.util.find_spec('pip') is None"
USER 1001

FROM defectdojo/defectdojo-nginx:3.6.200@sha256:9d86cda445362e82030e24e89cac3c78f15c334d06eac7331fbd72b086676bbe AS web
USER 0
ADD --checksum=sha256:d5de6c6b89fb1bd6574cb236d19a19f6635a6630e41f127a88b72c177f6ca321 https://registry.npmjs.org/parse5/-/parse5-8.1.1.tgz /tmp/parse5.tgz
ADD --checksum=sha256:f93f36ae30dbc07243b5ca8e060dee3713fc60968a9475715606c54fa48b48d9 https://registry.npmjs.org/entities/-/entities-9.0.0.tgz /tmp/entities.tgz
RUN cd /usr/share/nginx/html/static && rm -r parse5 \
 && mkdir -p parse5/node_modules/entities \
 && tar xzf /tmp/parse5.tgz -C parse5 --strip-components=1 \
 && tar xzf /tmp/entities.tgz -C parse5/node_modules/entities --strip-components=1 \
 && rm /tmp/parse5.tgz /tmp/entities.tgz
USER 1001
