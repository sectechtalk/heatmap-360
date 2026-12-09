# Caddy with the GoDaddy DNS module, so Caddy itself gets and renews the Let's Encrypt certificate through the DNS-01
# challenge: HeatMap 360 never has to be reachable from the Internet. Built in a container; nothing is installed on the
# host. Uses a different DNS host? Swap the module (https://github.com/caddy-dns) and the acme_dns line in Caddyfile.
FROM caddy:2-builder AS build
RUN xcaddy build --with github.com/caddy-dns/godaddy

FROM caddy:2-alpine
COPY --from=build /usr/bin/caddy /usr/bin/caddy
