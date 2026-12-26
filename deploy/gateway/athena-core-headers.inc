# Included by nginx.conf in each agent location. Core trusts X-Athena-Client-IP
# only from ATHENA_TRUSTED_PROXIES; overwrite whatever the client sent so it
# cannot pick its own rate-limit bucket.
proxy_set_header Host $host;
proxy_set_header X-Athena-Client-IP $remote_addr;
proxy_set_header X-Forwarded-For "";
