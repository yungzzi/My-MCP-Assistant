# MCPAssistant reverse proxy routes (included from /opt/personal-proxy/deploy/nginx.conf)
# Uses Docker's embedded DNS + variable proxy_pass so Nginx stays healthy even if mcp-hub is stopped.

location ^~ /.well-known/oauth- {
    resolver 127.0.0.11 valid=30s ipv6=off;
    set $mcp_upstream http://mcp-hub:8000;
    proxy_pass $mcp_upstream;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location = /.well-known/openid-configuration {
    resolver 127.0.0.11 valid=30s ipv6=off;
    set $mcp_upstream http://mcp-hub:8000;
    proxy_pass $mcp_upstream;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location ^~ /oauth/ {
    resolver 127.0.0.11 valid=30s ipv6=off;
    set $mcp_upstream http://mcp-hub:8000;
    proxy_pass $mcp_upstream;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location ~ ^/mcp(?:/|$) {
    resolver 127.0.0.11 valid=30s ipv6=off;
    set $mcp_upstream http://mcp-hub:8000;
    proxy_pass $mcp_upstream;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}

location = /ws/terminal {
    resolver 127.0.0.11 valid=30s ipv6=off;
    set $mcp_upstream http://mcp-hub:8000;
    proxy_pass $mcp_upstream;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
