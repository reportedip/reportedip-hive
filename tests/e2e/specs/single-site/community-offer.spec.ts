/**
 * A key the malware scanner handed over: Hive names where it came from, offers
 * the Community Network with a consent box and switches only after consent.
 * The expert mode tooltip closes with Escape (WCAG 1.4.13). The plugin pages
 * pass axe against WCAG 2.2 AA with the shared design system.
 *
 * The stack state the spec changes (keys, mode, quickstart flag, locale of the
 * admin) is kept in one option inside the container and put back at the end,
 * so no key ever leaves the container. Screenshots land in
 * reports/design-review/h1/ of the workspace.
 *
 * @package   ReportedIP_Hive
 * @author    Patrick Schlesinger <1@reportedip.com>
 * @copyright 2025-2026 Patrick Schlesinger
 * @license   GPL-2.0-or-later
 * @since     3.0.12
 */

import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { test, expect, loginAsAdmin } from '../../fixtures/admin';
import { php, wp } from '../../fixtures/wp';
import { workspaceRoot } from '../../fixtures/workspace';

const KEY = 'e2eh1scannerkey000000000000000c5d6';
const SHOTS = join(workspaceRoot(), 'reports', 'design-review', 'h1');
const ORIGIN = 'Key taken over from ReportedIP Malware Scanner, ending in c5d6. reportedip.com confirmed the Business plan for this key; Hive applies it in Community mode.';
const MARKER = `ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key_origin', array( 'source' => 'reportedip-malware-scanner', 'fingerprint' => hash( 'sha256', '${KEY}' ), 'tier' => 'business' ) );`;
const OPTIONS = [
	'reportedip_hive_api_key',
	'reportedip_hive_api_key_origin',
	'reportedip_hive_operation_mode',
	'reportedip_hive_wizard_completed',
	'reportedip_hive_known_tier',
	'reportedip_hive_community_consent',
	'reportedip_scanner_api_key',
	'reportedip_scanner_known_tier',
	'reportedip_scanner_can_use_scanner',
	'reportedip_scanner_key_fingerprint',
	'reportedip_scanner_key_rejected',
	'reportedip_scanner_key_checked',
	'reportedip_scanner_key_shared_hive',
];
const PAGES: Array<[string, string]> = [
	['dashboard', '/wp-admin/admin.php?page=reportedip-hive'],
	['activity', '/wp-admin/admin.php?page=reportedip-hive-security'],
	['protection', '/wp-admin/admin.php?page=reportedip-hive-protection'],
	['tools', '/wp-admin/admin.php?page=reportedip-hive-tools'],
	['access-key', '/wp-admin/admin.php?page=reportedip-hive-community&tab=settings'],
	['community', '/wp-admin/admin.php?page=reportedip-hive-community&tab=community'],
	['badges', '/wp-admin/admin.php?page=reportedip-hive-community&tab=badges'],
	['status', '/wp-admin/admin.php?page=reportedip-hive-debug'],
];

/** axe against WCAG 2.2 AA on the plugin part of the page (wp-admin chrome stays out), or the whole standalone quickstart. */
async function expectNoAxeViolations(page: Page, label: string): Promise<void> {
	let builder = new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa']);
	if ((await page.locator('.rip-wrap').count()) > 0) {
		builder = builder.include('.rip-wrap');
	}
	const result = await builder.analyze();
	const found = result.violations.flatMap((violation) =>
		violation.nodes.map((node) => ({ rule: violation.id, target: node.target.join(' '), data: 'color-contrast' === violation.id ? node.any[0]?.data : undefined })),
	);
	expect(found, `axe WCAG 2.2 AA on ${label}`).toEqual([]);
}

async function shot(page: Page, name: string): Promise<void> {
	const file = join(SHOTS, `${name}.png`);
	mkdirSync(dirname(file), { recursive: true });
	const { width, height } = page.viewportSize() ?? { width: 1280, height: 720 };
	await page.mouse.move(width - 1, height - 1);
	await page.screenshot({ path: file, fullPage: true });
}

function mode(): string {
	return php("echo get_site_option( 'reportedip_hive_operation_mode', '' );");
}

test.describe.serial('key from the scanner and the community offer', () => {
	test.beforeAll(() => {
		php(
			`$keep = array(); foreach ( ${JSON.stringify(OPTIONS).replace(/"/g, "'").replace('[', 'array(').replace(/]$/, ')')} as $o ) { $keep[ $o ] = get_site_option( $o, null ); }
			$keep['locale'] = get_user_meta( 1, 'locale', true );
			$keep['dismissed'] = get_user_meta( 1, 'reportedip_dismissed_community_offer', true );
			add_option( 'rip_e2e_h1_keep', $keep, '', false );
			update_user_meta( 1, 'locale', '' );
			delete_user_meta( 1, 'reportedip_dismissed_community_offer' );`,
		);
	});

	test.afterAll(() => {
		php(
			`$keep = get_option( 'rip_e2e_h1_keep' );
			if ( is_array( $keep ) ) {
				foreach ( $keep as $o => $v ) {
					if ( 'locale' === $o ) { update_user_meta( 1, 'locale', $v ); continue; }
					if ( 'dismissed' === $o ) { $v ? update_user_meta( 1, 'reportedip_dismissed_community_offer', $v ) : delete_user_meta( 1, 'reportedip_dismissed_community_offer' ); continue; }
					null === $v ? delete_site_option( $o ) : update_site_option( $o, $v );
				}
				delete_option( 'rip_e2e_h1_keep' );
				delete_transient( 'reportedip_hive_api_status' );
				delete_transient( 'reportedip_hive_api_quota' );
			}`,
		);
	});

	test('only the scanner has a key, Hive activated later names it and switches only with consent', async ({ page }) => {
		test.skip('yes' !== php("echo class_exists( 'ReportedIP_Scanner_Pro_License' ) ? 'yes' : 'no';"), 'needs ReportedIP Malware Scanner Pro in the stack');
		const addOn = 'active' === php("echo in_array( 'reportedip-hive-pro/reportedip-hive-pro.php', (array) get_option( 'active_plugins' ), true ) ? 'active' : 'off';");
		wp('plugin', 'deactivate', 'reportedip-hive-pro', 'reportedip-hive');
		php(
			`foreach ( array( 'reportedip_hive_api_key', 'reportedip_hive_api_key_origin', 'reportedip_hive_known_tier', 'reportedip_hive_wizard_completed', 'reportedip_scanner_key_shared_hive', 'reportedip_scanner_key_rejected' ) as $o ) { delete_site_option( $o ); }
			update_site_option( 'reportedip_hive_operation_mode', 'local' );
			delete_transient( 'reportedip_hive_api_status' );
			delete_transient( 'reportedip_hive_api_quota' );
			update_site_option( 'reportedip_scanner_api_key', '${KEY}' );
			update_site_option( 'reportedip_scanner_known_tier', 'business' );
			update_site_option( 'reportedip_scanner_can_use_scanner', '1' );
			update_site_option( 'reportedip_scanner_key_fingerprint', hash( 'sha256', '${KEY}' ) );
			update_site_option( 'reportedip_scanner_key_checked', time() );`,
		);
		wp('plugin', 'activate', 'reportedip-hive', ...(addOn ? ['reportedip-hive-pro'] : []));
		expect(php("echo '' === (string) get_site_option( 'reportedip_hive_api_key', '' ) ? 'none' : 'set';"), 'Hive starts without a key').toBe('none');

		await loginAsAdmin(page);
		await page.goto('/wp-admin/admin.php?page=reportedip-hive-quickstart');
		expect(php(`echo '${KEY}' === get_site_option( 'reportedip_hive_api_key' ) ? 'shared' : 'missing';`), 'the first admin page hands the key over').toBe('shared');
		await expect(page.locator('#rip-api-key-card .rip-key-origin')).toHaveText(ORIGIN);
		await shot(page, '1-quickstart-origin');
		await expectNoAxeViolations(page, 'quickstart with the origin');

		await page.goto('/wp-admin/admin.php?page=reportedip-hive-community&tab=settings');
		await expect(page.locator('.rip-key-origin')).toHaveText(ORIGIN);
		await shot(page, '2-access-key-origin');

		await page.goto('/wp-admin/admin.php?page=reportedip-hive');
		const card = page.locator('#rip-community-offer');
		await expect(card).toBeVisible();
		await expect(card.locator('.rip-community-offer__origin')).toHaveText(ORIGIN);
		await expect(card).toContainText('Reputation lookups: the IP address of every sign-in attempt and of every submission of a public form.');
		await expect(card).toContainText('the versions of Hive and WordPress');
		await expect(card.getByRole('checkbox', { name: 'I agree that this site sends this data to reportedip.com.' })).not.toBeChecked();
		await shot(page, '3-dashboard-offer');
		await expectNoAxeViolations(page, 'dashboard with the offer');

		await card.getByRole('button', { name: 'Switch to Community' }).click();
		await expect(card).toBeVisible();
		expect(mode(), 'no switch without the ticked box').toBe('local');

		await card.getByRole('checkbox').check();
		await card.getByRole('button', { name: 'Switch to Community' }).click();
		await expect(page.locator('.rip-alert--success[role="status"]')).toHaveText('Mode changed to Community Network');
		await expect(page.locator('#rip-community-offer')).toHaveCount(0);
		expect(mode()).toBe('community');
		expect(php("$c = get_site_option( 'reportedip_hive_community_consent' ); echo is_array( $c ) && 1 === (int) $c['user_id'] && 1 === (int) $c['version'] && $c['time'] > time() - 300 ? 'recorded' : 'missing';"), 'the consent is recorded').toBe('recorded');
		await shot(page, '4-dashboard-after-consent');
		await expectNoAxeViolations(page, 'dashboard after the switch');
		for (const tab of ['settings', 'community']) {
			await page.goto(`/wp-admin/admin.php?page=reportedip-hive-community&tab=${tab}`);
			await expectNoAxeViolations(page, `community page ${tab} in Community mode`);
		}
	});

	test('hiding the card holds for this user and changes nothing', async ({ page }) => {
		php(`ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key', '${KEY}' ); update_site_option( 'reportedip_hive_operation_mode', 'local' );`);
		await loginAsAdmin(page);
		await page.goto('/wp-admin/admin.php?page=reportedip-hive-community&tab=community');
		await page.locator('#rip-community-offer').getByRole('button', { name: 'Hide this card' }).click();
		await expect(page.locator('#rip-community-offer')).toHaveCount(0);
		expect(mode()).toBe('local');
		expect(php("echo get_user_meta( 1, 'reportedip_dismissed_community_offer', true ) ? 'hidden' : 'shown';")).toBe('hidden');
	});

	test('a key entered in Hive has no origin, also with a marker for another key', async ({ page }) => {
		php(`${MARKER} ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key', '${KEY}' ); delete_site_option( 'reportedip_hive_known_tier' );`);
		await loginAsAdmin(page);
		await page.goto('/wp-admin/admin.php?page=reportedip-hive-community&tab=settings');
		await expect(page.locator('.rip-key-origin'), 'the marker matches the key').toHaveText(ORIGIN);

		php("ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key', 'e2eh1typedkey00000000000000000a1b2' );");
		await page.goto('/wp-admin/admin.php?page=reportedip-hive-community&tab=settings');
		await expect(page.locator('#reportedip_hive_api_key')).toBeVisible();
		await expect(page.locator('.rip-key-origin'), 'the marker belongs to another key').toHaveCount(0);
	});

	test('the German admin reads the card and the origin in German', async ({ page }) => {
		php(
			`ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key', '${KEY}' ); ${MARKER}
			update_site_option( 'reportedip_hive_operation_mode', 'local' );
			delete_user_meta( 1, 'reportedip_dismissed_community_offer' );
			delete_site_option( 'reportedip_hive_known_tier' );
			delete_transient( 'reportedip_hive_api_status' );
			delete_transient( 'reportedip_hive_api_quota' );
			update_user_meta( 1, 'locale', 'de_DE' );`,
		);
		await loginAsAdmin(page);
		await page.goto('/wp-admin/admin.php?page=reportedip-hive');
		const card = page.locator('#rip-community-offer');
		await expect(card).toBeVisible();
		await expect(card.locator('.rip-community-offer__origin')).not.toContainText('Key taken over');
		await shot(page, '5-de-dashboard-offer');
		await page.goto('/wp-admin/admin.php?page=reportedip-hive-community&tab=settings');
		await shot(page, '6-de-access-key-origin');
		php("update_user_meta( 1, 'locale', '' );");
	});
});

test.describe('expert mode tooltip', () => {
	test('Escape closes the tooltip under the pointer or with the focus until it is left', async ({ page }) => {
		await loginAsAdmin(page);
		await page.goto('/wp-admin/admin.php?page=reportedip-hive');
		const info = page.locator('.rip-expert-toggle__info');
		const tip = info.locator('.rip-tooltip');

		await page.keyboard.press('Escape');
		await expect(info).not.toHaveClass(/rip-expert-toggle__info--closed/);

		await info.hover();
		await expect(tip).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(tip).toBeHidden();
		await page.mouse.move(1, 1);
		await info.hover();
		await expect(tip).toBeVisible();

		await page.mouse.move(1, 1);
		await info.focus();
		await expect(tip).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(tip).toBeHidden();
		await page.locator('#rip-expert-mode').focus();
		await info.focus();
		await expect(tip).toBeVisible();
	});
});

test.describe('design system on the plugin pages', () => {
	test.afterAll(() => {
		php("global $wpdb; $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . ReportedIP_Hive_Schema::table( 'reportedip_hive_logs' ) . ' WHERE ip_address IN (%s, %s, %s)', '203.0.113.250', '203.0.113.251', '203.0.113.252' ) );");
	});

	for (const [name, path] of PAGES) {
		test(`${name} passes axe`, async ({ page }) => {
			if ('activity' === name) {
				php(
					`$log = ReportedIP_Hive_Logger::get_instance();
					$log->log_security_event( 'critical', '203.0.113.250', array( 'message' => 'e2e critical row' ), 'critical' );
					$log->log_security_event( 'critical', '203.0.113.251', array( 'message' => 'e2e high row' ), 'high' );
					$log->log_security_event( 'critical', '203.0.113.252', array( 'message' => 'e2e medium row' ), 'medium' );`,
				);
			}
			await loginAsAdmin(page);
			await page.goto(path);
			if ('activity' === name) {
				await expect(page.locator('.severity-critical').first(), 'a critical row is on the page').toBeVisible();
			}
			await expect(page.locator('.rip-wrap')).toBeVisible();
			await shot(page, `pages/${name}`);
			await expectNoAxeViolations(page, name);
		});
	}
});
