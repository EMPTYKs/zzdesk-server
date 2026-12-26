#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
[ -f .env ] || { echo "Missing root-owned .env"; exit 1; }
set -a
. ./.env
set +a
: "${CERTBOT_IMAGE:?set vetted Certbot >=5.4 image}"
exec 9>.renew.lock
flock -n 9 || exit 0
cert=letsencrypt/live/zzdesk-ip/fullchain.pem
loaded=$(cat .loaded-tls-cert.sha256 2>/dev/null || true)
docker run --rm --pull never --name zzdesk-acme-renew \
    -v "$PWD/letsencrypt:/etc/letsencrypt" \
    -v "$PWD/webroot:/var/www/acme" \
    "$CERTBOT_IMAGE" renew --cert-name zzdesk-ip --quiet --non-interactive --no-random-sleep-on-renew
after=$(sha256sum "$cert" | cut -d" " -f1)
if [ "$loaded" != "$after" ]; then
    docker exec zzdesk-tls-nginx nginx -t
    docker exec zzdesk-tls-nginx nginx -s reload
    printf "%s\n" "$after" > .loaded-tls-cert.sha256.tmp
    mv .loaded-tls-cert.sha256.tmp .loaded-tls-cert.sha256
fi
