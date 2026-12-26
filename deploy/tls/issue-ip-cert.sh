#!/bin/sh
# Run from the installed deployment directory, never from an untrusted checkout.
set -eu
cd "$(dirname "$0")"
umask 077
[ -f .env ] || { echo "Missing root-owned .env"; exit 1; }
set -a
. ./.env
set +a
: "${PUBLIC_IP:?set actual public IP}"
: "${ACME_EMAIL:?set operator email}"
: "${CERTBOT_IMAGE:?set vetted Certbot >=5.4 image}"
case "${1:-}" in
    --staging) certdir=letsencrypt-staging; staging=--staging ;;
    --production) certdir=letsencrypt; staging= ;;
    *) echo "Usage: sh issue-ip-cert.sh --staging|--production"; exit 2 ;;
esac
python3 -c 'import ipaddress,sys; assert ipaddress.ip_address(sys.argv[1]).is_global, "A real publicly routed IP is required"' "$PUBLIC_IP"
mkdir -p "$certdir" webroot
chmod 700 "$certdir"
chmod 755 webroot # Nginx worker must be able to serve HTTP-01 files
# Webroot must already be externally accessible via HTTP/80. CA staging is
# mandatory for first-time testing; it must NOT become the client trust root.
docker run --rm --pull never \
    -v "$PWD/$certdir:/etc/letsencrypt" \
    -v "$PWD/webroot:/var/www/acme" \
    "$CERTBOT_IMAGE" certonly $staging --webroot -w /var/www/acme \
    --preferred-profile shortlived --ip-address "$PUBLIC_IP" \
    --cert-name zzdesk-ip --email "$ACME_EMAIL" --agree-tos --non-interactive
echo "Certificate issuance completed: $certdir/live/zzdesk-ip (do not copy its private key)."
