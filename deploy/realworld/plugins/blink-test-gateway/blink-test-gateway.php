<?php
/**
 * Plugin Name: Blink test card gateway
 * Description: Test-only WooCommerce payment gateway for Blink's real-world validation. It renders card inputs (number, expiry, CVC) on the checkout and refuses every order. No card data is stored, processed or sent anywhere.
 * Version: 1.0.0
 * Requires Plugins: woocommerce
 * License: MIT
 *
 * Safety (Blink CLAUDE.md): this is not a payment integration and not a skimmer.
 * - The card inputs have no `name` attribute, so they are never part of a form submission or
 *   of WooCommerce's checkout serialization (the way hosted-field gateways behave).
 * - process_payment() never reads card data and always fails the payment, so no order is
 *   ever placed through this gateway.
 * - There are no API keys, no network calls and no settings beyond title and description.
 */

defined( 'ABSPATH' ) || exit;

add_action(
	'plugins_loaded',
	static function () {
		if ( ! class_exists( 'WC_Payment_Gateway_CC' ) ) {
			return;
		}

		/**
		 * Renders WooCommerce's standard credit card form and refuses every payment.
		 */
		final class Blink_Test_Card_Gateway extends WC_Payment_Gateway_CC {

			public function __construct() {
				$this->id                 = 'blink_test_card';
				$this->method_title       = 'Blink test card';
				$this->method_description = 'Test-only card form for Blink validation. Refuses every order; no card data leaves the browser.';
				$this->has_fields         = true;
				$this->supports           = array( 'products' );
				$this->init_form_fields();
				$this->init_settings();
				$this->title       = $this->get_option( 'title', 'Credit card (test)' );
				$this->description = $this->get_option( 'description', '' );
				add_action(
					'woocommerce_update_options_payment_gateways_' . $this->id,
					array( $this, 'process_admin_options' )
				);
			}

			public function init_form_fields() {
				$this->form_fields = array(
					'enabled'     => array(
						'title'   => 'Enable',
						'type'    => 'checkbox',
						'default' => 'no',
					),
					'title'       => array(
						'title'   => 'Title',
						'type'    => 'text',
						'default' => 'Credit card (test)',
					),
					'description' => array(
						'title'   => 'Description',
						'type'    => 'text',
						'default' => 'Test gateway: no order is ever accepted.',
					),
				);
			}

			/**
			 * No `name` attribute: the browser never submits these inputs.
			 *
			 * @param string $name Field name.
			 */
			public function field_name( $name ) {
				return '';
			}

			/**
			 * Never reads card data; never accepts an order.
			 *
			 * @param int $order_id Order id.
			 */
			public function process_payment( $order_id ) {
				wc_add_notice( 'Blink test gateway: orders are never accepted.', 'error' );
				return array( 'result' => 'failure' );
			}
		}

		add_filter(
			'woocommerce_payment_gateways',
			static function ( $gateways ) {
				$gateways[] = 'Blink_Test_Card_Gateway';
				return $gateways;
			}
		);
	}
);
