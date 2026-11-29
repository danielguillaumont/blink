#!/bin/sh
# WP-CLI entry point for the real-world validation stack (runs in the wordpress:cli image).
#
#   provision                  install WordPress, Storefront, WooCommerce, the test gateway
#                              and one product; idempotent
#   scenario NAME [CANARY]     switch the tamper mu-plugin; CANARY is a harness-supplied test
#                              card number (411111..., Luhn-valid) for canary_beacon
#   wp ARGS...                 any other WP-CLI command
#
# Everything here talks to the local database and files only, except `provision`, which
# downloads the pinned theme and plugin from wordpress.org.
set -eu

WOOCOMMERCE_VERSION=11.3.1
STOREFRONT_VERSION=4.6.2
SCENARIOS="clean new_third_party_script csp_weakened form_overlay canary_beacon"

log() { printf '== %s\n' "$*" >&2; }

wait_for_db() {
  i=0
  until wp db check --quiet >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { echo "database not reachable" >&2; exit 1; }
    sleep 2
  done
}

provision() {
  wait_for_db
  if ! wp core is-installed 2>/dev/null; then
    log "installing WordPress at $BLINK_WP_URL"
    # The admin password is random and never printed: WP-CLI acts as --user=admin without one.
    wp core install --url="$BLINK_WP_URL" --title="Blink Lab Store" --admin_user=admin \
      --admin_password="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
      --admin_email=admin@blink-lab.invalid --skip-email
  fi
  wp option update blog_public 0
  wp option update permalink_structure '/%postname%/'
  # Standard WordPress rewrite rules (WP-CLI can't detect mod_rewrite to write them itself).
  cat > /var/www/html/.htaccess <<'HTACCESS'
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
HTACCESS

  log "theme and plugins"
  if [ "$(wp theme get storefront --field=version 2>/dev/null || true)" != "$STOREFRONT_VERSION" ]; then
    wp theme install storefront --version="$STOREFRONT_VERSION" --force
  fi
  wp theme activate storefront
  if [ "$(wp plugin get woocommerce --field=version 2>/dev/null || true)" != "$WOOCOMMERCE_VERSION" ]; then
    wp plugin install woocommerce --version="$WOOCOMMERCE_VERSION" --force
  fi
  wp plugin activate woocommerce blink-test-gateway
  wp plugin delete akismet hello >/dev/null 2>&1 || true

  log "WooCommerce settings (guest checkout, no coming-soon mode, no tracking)"
  wp option update woocommerce_default_country "US:CA"
  wp option update woocommerce_store_address "1 Test Street"
  wp option update woocommerce_store_city "Testville"
  wp option update woocommerce_store_postcode "94000"
  wp option update woocommerce_currency USD
  wp option update woocommerce_calc_taxes no
  wp option update woocommerce_enable_guest_checkout yes
  wp option update woocommerce_enable_checkout_login_reminder no
  wp option update woocommerce_enable_signup_and_login_from_checkout no
  wp option update woocommerce_coming_soon no
  wp option update woocommerce_store_pages_only no
  wp option update woocommerce_allow_tracking no
  wp option update woocommerce_show_marketplace_suggestions no
  for gateway in bacs cheque cod; do
    wp option update "woocommerce_${gateway}_settings" '{"enabled":"no"}' --format=json
  done
  wp option update woocommerce_blink_test_card_settings \
    '{"enabled":"yes","title":"Credit card (test)","description":"Test gateway: no order is ever accepted."}' \
    --format=json

  log "classic (shortcode) cart and checkout pages"
  wp wc tool run install_pages --user=admin >/dev/null
  cart=$(wp option get woocommerce_cart_page_id)
  checkout=$(wp option get woocommerce_checkout_page_id)
  wp post update "$cart" --post_content='<!-- wp:shortcode -->[woocommerce_cart]<!-- /wp:shortcode -->'
  wp post update "$checkout" --post_content='<!-- wp:shortcode -->[woocommerce_checkout]<!-- /wp:shortcode -->'

  log "one product"
  if [ -z "$(wp post list --post_type=product --name=blink-test-notebook --field=ID)" ]; then
    wp wc product create --user=admin --name="Blink Test Notebook" --slug=blink-test-notebook \
      --type=simple --regular_price=19.00 --virtual=true --status=publish \
      --description="A product for Blink's real-world validation. Orders are never accepted." \
      >/dev/null
  fi

  log "tamper mu-plugin origins"
  wp option update blink_lab_cdn_origin "$BLINK_CDN_ORIGIN"
  wp option update blink_lab_attacker_origin "$BLINK_ATTACKER_ORIGIN"
  scenario clean
  wp rewrite flush
  wp cache flush >/dev/null 2>&1 || true
  log "provisioned: $BLINK_WP_URL/product/blink-test-notebook/"
}

scenario() {
  name=${1:?scenario name}
  canary=${2:-}
  case " $SCENARIOS " in
    *" $name "*) ;;
    *) echo "unknown scenario '$name' (one of: $SCENARIOS)" >&2; exit 2 ;;
  esac
  if [ -n "$canary" ]; then
    case $canary in
      411111[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
      *) echo "the canary must be a 16-digit test number starting 411111" >&2; exit 2 ;;
    esac
    wp option update blink_lab_canary "$canary" >/dev/null
  else
    wp option delete blink_lab_canary >/dev/null 2>&1 || true
  fi
  wp option update blink_lab_scenario "$name" >/dev/null
  log "scenario: $name"
}

cmd=${1:-provision}
[ $# -gt 0 ] && shift
case $cmd in
  provision) provision ;;
  scenario) scenario "$@" ;;
  wp) exec wp "$@" ;;
  *) exec wp "$cmd" "$@" ;;
esac
