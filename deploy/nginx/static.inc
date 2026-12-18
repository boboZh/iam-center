# Reserved namespaces must never fall back to a SPA.
location ~ ^/(api|oauth2|\.well-known|bff|internal|actuator|swagger-ui|v3)(/|$) {
    return 404;
}
location = /index.html { try_files $uri =404; }
location / { try_files $uri /index.html; }
