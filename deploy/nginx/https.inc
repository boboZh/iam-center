access_log /dev/stdout iam;
ssl_certificate /etc/nginx/tls/fullchain.pem;
ssl_certificate_key /etc/nginx/tls/privkey.pem;
if ($ssl_server_name != $host) { return 421; }

proxy_set_header Host $host:8443;
proxy_set_header Forwarded "";
proxy_set_header X-Forwarded-Host $host:8443;
proxy_set_header X-Forwarded-Port 8443;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Prefix "";
proxy_set_header X-Real-IP $remote_addr;
