import { execFileSync } from 'node:child_process';
import type { APIRequestContext } from '@playwright/test';
import { test, expect } from '../../fixtures/admin';
import { resetAdminBaseline } from '../../fixtures/admin-reset';
import { FORCE_FREE_PHP, forceTierPhp } from '../../fixtures/tier';

/**
 * Execution proof on third-party forms (since 2.1.58), free part.
 *
 * Same claim as form-proof.spec.ts and the same reason PHPUnit cannot carry
 * it: a real browser has to get through and a bare POST has to be refused.
 * The free plugin ships the Contact Form 7 adapter; the six Business
 * adapters (Formidable, Elementor, Ultimate Member, Gravity Forms, WPForms,
 * Forminator) live in the add-on and are driven by its own suite. This run
 * expects the add-on to be off and also proves that a stored switch alone
 * arms none of them then.
 *
 * Fixtures the stack already carries:
 *
 *   Contact Form 7   post 700, page /rip-e2e-cf7-page/
 *   Formidable       form_id 2, form_key ripe2efrm, page /rip-e2e-frm-page/
 *   Elementor Pro    widget ripfrm01 on post 703, page /rip-e2e-elementor-page/
 *
 * Serial: the specs mutate shared plugin state on the long-lived stack.
 */

const WP_CONTAINER = process.env.RIP_E2E_WP_CONTAINER ?? 'reportedip-hive-suite-wordpress-1';

/** The anchor field name on every surface this plugin does not own. */
const ANCHOR = '_reportedip_hive_hp';

const CF7_PAGE = '/rip-e2e-cf7-page/';
const FRM_PAGE = '/rip-e2e-frm-page/';
const ELEMENTOR_PAGE = '/rip-e2e-elementor-page/';
const ELEMENTOR_WIDGET = 'ripfrm01';

/**
 * Object ids the fixture hands back. Nothing here may be hard-coded: the three
 * forms are built by `fixtures/form-plugins-setup.php` on whichever machine
 * runs the suite, and a stack that has never seen them numbers them its own
 * way.
 */
let CF7_POST = '0';
let CF7_UNIT_TAG = '';
let ELEMENTOR_POST = '0';
let FRM_FORM = '0';
let FRM_NAME_FIELD = '0';
let FRM_TEXT_FIELD = '0';

/**
 * Every adapter switch, the seven of the add-on included: they are set here as
 * well, so the cases prove that a stored switch alone arms nothing while the
 * add-on is off.
 */
const ADAPTER_OPTIONS = [
	'reportedip_hive_form_proof_cf7',
	'reportedip_hive_form_proof_formidable',
	'reportedip_hive_form_proof_elementor',
	'reportedip_hive_form_proof_um',
	'reportedip_hive_form_proof_gravity',
	'reportedip_hive_form_proof_wpforms',
	'reportedip_hive_form_proof_forminator',
	'reportedip_hive_form_proof_eu_owb',
	'reportedip_hive_form_proof_divi',
	'reportedip_hive_form_proof_bricks',
];

/**
 * Run a WP-CLI command inside the single-site WordPress container. Uses an
 * argument vector so PHP snippets survive the Windows shell unquoted.
 */
function wp(...args: string[]): string {
	return execFileSync('docker', ['exec', WP_CONTAINER, 'wp', '--allow-root', ...args], {
		encoding: 'utf8',
	})
		.toString()
		.trim();
}

/**
 * Run one PHP snippet in the container. Every helper batches its whole job
 * into a single call: one `docker exec` costs about five seconds here.
 */
function php(code: string): string {
	return wp('eval', code.replace(/\s*\n\s*/g, ' ').trim());
}

function phpTolerant(code: string): string {
	try {
		return php(code);
	} catch {
		return '';
	}
}

/**
 * Build the three forms and read their ids back.
 *
 * Idempotent, so a repeated run costs one call and changes nothing.
 */
function seedForms(): void {
	const out = wp(
		'eval-file',
		'wp-content/plugins/reportedip-hive/tests/e2e/fixtures/form-plugins-setup.php'
	);
	const read = (key: string): string =>
		out
			.split(/\s+/)
			.map((pair) => pair.split('='))
			.find((pair) => pair[0] === key)?.[1] ?? '0';

	CF7_POST = read('cf7');
	ELEMENTOR_POST = read('elementor');
	FRM_FORM = read('frm');
	FRM_NAME_FIELD = read('frm_name');
	FRM_TEXT_FIELD = read('frm_text');

	const page = php(
		`$p = get_posts(array('name' => 'rip-e2e-cf7-page', 'post_type' => 'page', 'post_status' => 'any', 'numberposts' => 1)); echo $p ? (int) $p[0]->ID : 0;`
	);
	CF7_UNIT_TAG = `wpcf7-f${CF7_POST}-p${page}-o1`;
}

/**
 * Let jQuery through, or take it away again.
 *
 * `docker/mu-plugins/rip-jquery-off-test.php` strips jQuery from the front end
 * to prove the hidden login survives a theme without it. Formidable and
 * Elementor both need it, so their browser cases would fail for a reason that
 * has nothing to do with this plugin. The switch is a file in the mounted
 * profiles directory.
 */
function setJquery(on: boolean): void {
	execFileSync('docker', [
		'exec',
		WP_CONTAINER,
		'sh',
		'-c',
		on ? 'touch /profiles/jquery-on.txt' : 'rm -f /profiles/jquery-on.txt',
	]);
}

function setAdapters(on: boolean): void {
	php(
		ADAPTER_OPTIONS.map(
			(option) => `ReportedIP_Hive_Option_Routing::set('${option}', ${on ? 1 : 0});`
		).join(' ') + ` ReportedIP_Hive_Form_Proof::stamp_adapters_since();`
	);
}

/** Push the adapter grace far enough into the past that it has run out. */
function expireGrace(): void {
	php(
		"ReportedIP_Hive_Option_Routing::set('reportedip_hive_form_adapters_since', time() - 172800);"
	);
}

/** The per-install proof field name, prefixed the way an adapter carries it. */
function proofField(): string {
	return php("echo '_' . ReportedIP_Hive_Form_Proof::get_instance()->field_name();");
}

/** How many `form_proof_failed` rows the log holds. */
function failureLogCount(): number {
	return Number(
		php(`
			global $wpdb;
			echo (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->base_prefix}reportedip_hive_logs WHERE event_type = 'form_proof_failed'");
		`)
	);
}

/**
 * How many filled decoys have been escalated.
 *
 * A filled decoy is certain evidence and goes straight to the sensor
 * dispatcher since 2.1.66, so the row to count is the escalation, not an
 * attempt counter that is never written any more.
 */
function spamEscalationCount(): number {
	return Number(
		php(`
			global $wpdb;
			echo (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->base_prefix}reportedip_hive_logs WHERE event_type = 'form_spam_threshold_exceeded'");
		`)
	);
}

/**
 * Lift every automatic block on the test address.
 *
 * The stack is shared with hand testing. Guard hits from a session before
 * this one sit in the queue file until the cron imports them, and that
 * import can land a seven-day block on the address the browser uses seconds
 * before the first page load here. The block page carries no form, so every
 * anchor count reads zero and nothing points at the real cause.
 */
function releaseBlocks(): void {
	php(`
		global $wpdb;
		$prefix = $wpdb->base_prefix . 'reportedip_hive_';
		$wpdb->query("DELETE FROM {$prefix}attempts WHERE attempt_type = 'form_spam'");
		$wpdb->query("DELETE FROM {$prefix}blocked WHERE block_type = 'automatic'");
		if (class_exists('ReportedIP_Hive_WAF_Dropin_Manager')) {
			ReportedIP_Hive_WAF_Dropin_Manager::get_instance()->sync();
		}
	`);
}

/**
 * Drop the escalation rows and lift the block they produced.
 *
 * The block matters more than the rows: the first filled decoy now blocks the
 * address that sent it, and that address is the one this suite runs from. A
 * case that fills a decoy and then loads a page has to come through here in
 * between or it reads the refusal page instead of the form.
 */
function clearSpamEscalations(): void {
	php(`
		global $wpdb;
		$prefix = $wpdb->base_prefix . 'reportedip_hive_';
		$wpdb->query("DELETE FROM {$prefix}logs WHERE event_type = 'form_spam_threshold_exceeded'");
		$wpdb->query("DELETE FROM {$prefix}attempts WHERE attempt_type = 'form_spam'");
		$wpdb->query("DELETE FROM {$prefix}blocked WHERE block_type = 'automatic'");
		if (class_exists('ReportedIP_Hive_WAF_Dropin_Manager')) {
			ReportedIP_Hive_WAF_Dropin_Manager::get_instance()->sync();
		}
	`);
}

/** How many Formidable entries the fixture form holds. */
function formidableEntryCount(): number {
	return Number(
		php(`
			global $wpdb;
			echo (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}frm_items WHERE form_id = ${FRM_FORM}");
		`)
	);
}

function clearFormidableEntries(): void {
	php(`
		global $wpdb;
		$wpdb->query("DELETE FROM {$wpdb->prefix}frm_items WHERE form_id = ${FRM_FORM}");
	`);
}

/**
 * Formidable ships an execution proof and a honeypot of its own, so a raw POST
 * is refused before our adapter ever runs. The isolating specs switch both off
 * and one spec at the end puts them back and drives a real browser, which is
 * the only way to show the two layers do not refuse each other's traffic.
 */
function setFormidableOwnGuards(on: boolean): void {
	php(`
		$settings = get_option('frm_options', array());
		if (is_array($settings)) {
			$settings['antispam'] = ${on ? 1 : 0};
			$settings['honeypot'] = '${on ? 'basic' : 'none'}';
			update_option('frm_options', $settings);
		}
	`);
}

/**
 * Assemble a multipart body by hand.
 *
 * Contact Form 7 answers anything that is not multipart with a 415, and
 * Playwright's own `multipart` option silently leaves out every field whose
 * value is an empty string. An empty anchor is exactly what a browser that ran
 * the script sends, so the difference between "empty" and "not there" is the
 * one this spec is about and the body has to be written out here.
 */
function multipartBody(fields: Record<string, string>): { body: Buffer; type: string } {
	const boundary = `----ripE2E${Date.now()}${Math.random().toString(36).slice(2)}`;
	const parts = Object.entries(fields).map(
		([name, value]) =>
			`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
	);

	return {
		body: Buffer.from(`${parts.join('')}--${boundary}--\r\n`, 'utf8'),
		type: `multipart/form-data; boundary=${boundary}`,
	};
}

/** Post straight at the Contact Form 7 endpoint, the way a blind bot does. */
async function postCf7(
	request: APIRequestContext,
	extra: Record<string, string> = {}
): Promise<Record<string, unknown>> {
	const { body, type } = multipartBody({
		_wpcf7: CF7_POST,
		_wpcf7_unit_tag: CF7_UNIT_TAG,
		'your-name': 'E2E Prober',
		'your-email': 'e2e-prober@example.com',
		'your-message': `An ordinary enquiry written at ${Date.now()}.`,
		...extra,
	});

	const response = await request.post(
		`/wp-json/contact-form-7/v1/contact-forms/${CF7_POST}/feedback`,
		{
			data: body,
			headers: { 'content-type': type },
			failOnStatusCode: false,
		}
	);

	return (await response.json()) as Record<string, unknown>;
}

/**
 * Post at Contact Form 7 and insist the refusal is ours.
 *
 * Contact Form 7 files a submission as spam for reasons of its own too, an
 * unverified nonce among them, so a green assertion on the status alone can
 * mean our adapter never ran. The log row is the only evidence that names us.
 */
async function expectCf7Refused(
	request: APIRequestContext,
	extra: Record<string, string> = {}
): Promise<void> {
	const logsBefore = failureLogCount();
	const body = await postCf7(request, extra);

	expect(body.status).toBe('spam');
	expect(
		failureLogCount(),
		'the refusal must come from our adapter, not from Contact Form 7'
	).toBeGreaterThan(logsBefore);
}

/** Post straight at the Elementor Pro form endpoint. */
async function postElementor(
	request: APIRequestContext,
	extra: Record<string, string> = {}
): Promise<Record<string, unknown>> {
	const response = await request.post('/wp-admin/admin-ajax.php', {
		form: {
			action: 'elementor_pro_forms_send_form',
			post_id: ELEMENTOR_POST,
			form_id: ELEMENTOR_WIDGET,
			queried_id: ELEMENTOR_POST,
			'form_fields[name]': 'E2E Prober',
			'form_fields[message]': `An ordinary enquiry written at ${Date.now()}.`,
			...extra,
		},
		failOnStatusCode: false,
	});

	return (await response.json()) as Record<string, unknown>;
}

/**
 * Post straight at the Formidable fixture page.
 *
 * `item_key` carries no value and still has to be on the wire:
 * `FrmEntriesController::process_entry()` returns before any validation when
 * the field is missing, so a post without it is dropped by Formidable and
 * never reaches the adapter at all.
 */
async function postFormidable(
	request: APIRequestContext,
	extra: Record<string, string> = {}
): Promise<number> {
	const response = await request.post(FRM_PAGE, {
		form: {
			frm_action: 'create',
			form_id: FRM_FORM,
			form_key: 'ripe2efrm',
			item_key: '',
			[`item_meta[${FRM_NAME_FIELD}]`]: 'E2E Prober',
			[`item_meta[${FRM_TEXT_FIELD}]`]: `An ordinary enquiry written at ${Date.now()}.`,
			...extra,
		},
		maxRedirects: 0,
		failOnStatusCode: false,
	});

	return response.status();
}

test.describe.configure({ mode: 'serial' });

test.describe('form adapters', () => {
	test.beforeAll(() => {
		resetAdminBaseline();
		releaseBlocks();
		seedForms();
		setJquery(true);
		php(`
			${forceTierPhp('business')}
			ReportedIP_Hive_Option_Routing::set('reportedip_hive_form_proof_enabled', 1);
			ReportedIP_Hive_Option_Routing::set('reportedip_hive_reputation_on_forms', 0);
		`);
		setAdapters(true);
		setFormidableOwnGuards(false);
		expireGrace();
	});

	test.afterAll(() => {
		setJquery(false);
		setFormidableOwnGuards(true);
		phpTolerant(`
			${ADAPTER_OPTIONS.map((option) => `ReportedIP_Hive_Option_Routing::delete('${option}');`).join(' ')}
			ReportedIP_Hive_Option_Routing::delete('reportedip_hive_form_adapters_since');
			ReportedIP_Hive_Option_Routing::delete('reportedip_hive_form_proof_enabled');
			ReportedIP_Hive_Option_Routing::delete('reportedip_hive_reputation_on_forms');
			${FORCE_FREE_PHP}
			global $wpdb;
			$prefix = $wpdb->base_prefix . 'reportedip_hive_';
			$wpdb->query("DELETE FROM {$prefix}attempts WHERE attempt_type = 'form_spam'");
			$wpdb->query("DELETE FROM {$prefix}blocked WHERE block_type = 'automatic'");
			$wpdb->query("DELETE FROM {$wpdb->prefix}frm_items WHERE form_id = ${FRM_FORM}");
			if (class_exists('ReportedIP_Hive_WAF_Dropin_Manager')) {
				ReportedIP_Hive_WAF_Dropin_Manager::get_instance()->sync();
			}
		`);
	});

	/**
	 * Case 1: the anchor reaches every form, exactly once each. Twice would
	 * mean the later value overwrites the earlier one and the verdict reads a
	 * field nobody filled.
	 */
	for (const [label, url] of [
		['Contact Form 7', CF7_PAGE],
	] as const) {
		test(`${label} renders the anchor exactly once`, async ({ page }) => {
			await page.goto(url);
			await page.waitForLoadState('domcontentloaded');

			await expect(page.locator('form input.rip-fp-anchor')).toHaveCount(1);
			await expect(page.locator(`form input[name="${ANCHOR}"]`)).toHaveCount(1);
		});
	}

	/** Case 2: a real browser fills the form in and is accepted. */
	test('a real browser gets through Contact Form 7', async ({ page }) => {
		await page.goto(CF7_PAGE);
		await page.fill('input[name="your-name"]', 'E2E Reader');
		await page.fill('input[name="your-email"]', 'e2e-reader@example.com');
		await page.fill('textarea[name="your-message"]', 'An ordinary enquiry from a reader.');
		await page.click('.wpcf7-submit');

		await expect(page.locator('form.wpcf7-form')).toHaveAttribute('data-status', 'sent');
	});

	/** Case 3: a bare POST carrying none of our fields, past the grace. */
	test('a bare post without our fields is refused on Contact Form 7', async ({ request }) => {
		await expectCf7Refused(request);
	});

	/** Case 4: a filled decoy is refused, logged and escalated at once. */
	test('a filled decoy is refused, logged and escalated', async ({ request }) => {
		clearSpamEscalations();

		await expectCf7Refused(request, { [ANCHOR]: 'http://spam.example' });

		expect(spamEscalationCount(), 'one filled decoy is enough').toBe(1);

		clearSpamEscalations();
	});

	/** Case 5: an empty anchor without the proof field is refused but never escalated. */
	test('a client that never ran the script is refused but not escalated', async ({ request }) => {
		clearSpamEscalations();

		await expectCf7Refused(request, { [ANCHOR]: '' });

		expect(
			spamEscalationCount(),
			'a browser without JavaScript must never be blocked for it'
		).toBe(0);
	});

	/** The proof field alone, spelled correctly, is what lets a post through. */
	test('a post carrying both fields is accepted', async ({ request }) => {
		const field = proofField();
		const body = await postCf7(request, { [ANCHOR]: '', [field]: '1' });

		expect(body.status).toBe('mail_sent');
	});

	/**
	 * Case 6: the grace. A page served from a cache filled before the switch
	 * carries no anchor at all, and refusing those readers on day one is worse
	 * than the spam it stops.
	 */
	test('during the grace a post without our fields still passes', async ({ request }) => {
		php("ReportedIP_Hive_Option_Routing::set('reportedip_hive_form_adapters_since', time());");

		const body = await postCf7(request);

		expect(body.status).toBe('mail_sent');

		expireGrace();
	});

	/**
	 * Case 7: the plan decides which adapters are armed. Contact Form 7 is
	 * free, every other form plugin needs Business, so Free and Professional
	 * look the same here.
	 */
	for (const [label, tierPhp] of [
		['free', FORCE_FREE_PHP],
		['professional', forceTierPhp('professional')],
	] as const) {
		test(`the ${label} plan arms Contact Form 7 and leaves the other two inert`, async ({
			request,
		}) => {
			php(tierPhp);

			await expectCf7Refused(request);

			const elementor = await postElementor(request);

			expect(elementor.success, 'Elementor needs the Business plan').toBe(true);

			clearFormidableEntries();
			await postFormidable(request);
			expect(formidableEntryCount(), 'Formidable needs the Business plan').toBe(1);

			php(forceTierPhp('business'));
		});
	}

	/**
	 * Without the add-on Contact Form 7 is the only adapter, on every plan:
	 * Business and every switch on still leave Formidable and Elementor
	 * without an anchor and without a judgement, exactly like a 2.1.74 plan
	 * that did not cover them.
	 */
	test('without the add-on business arms Contact Form 7 only', async ({ page, request }) => {
		test.skip(process.env.RIP_E2E_WITH_PRO === '1', 'with the add-on Business arms every adapter, as 2.1.74 (pro suite form-adapters)');
		await expectCf7Refused(request);

		const elementor = await postElementor(request);

		expect(elementor.success, 'Elementor is an add-on adapter').toBe(true);

		clearFormidableEntries();
		await postFormidable(request);
		expect(formidableEntryCount(), 'Formidable is an add-on adapter').toBe(1);

		for (const url of [FRM_PAGE, ELEMENTOR_PAGE]) {
			await page.goto(url);
			await page.waitForLoadState('domcontentloaded');
			await expect(page.locator('form input.rip-fp-anchor'), url).toHaveCount(0);
		}
	});

	/** Case 8: the off switch. */
	test('the switches release the adapters', async ({ request }) => {
		setAdapters(false);

		const cf7 = await postCf7(request);
		const elementor = await postElementor(request);

		expect(cf7.status).toBe('mail_sent');
		expect(elementor.success).toBe(true);

		setAdapters(true);
		expireGrace();
	});

	/**
	 * Case 9: two forms on one page. The anchor name is the same on both, so a
	 * second form must carry its own copy rather than share or overwrite the
	 * first one's.
	 */
	test('two forms on one page both get through', async ({ page }) => {
		const pageId = php(`
			$existing = get_posts(array('name' => 'rip-e2e-two-forms', 'post_type' => 'page', 'post_status' => 'any', 'numberposts' => 1));
			$id = $existing ? (int) $existing[0]->ID : (int) wp_insert_post(array(
				'post_title' => 'RIP E2E two forms',
				'post_name' => 'rip-e2e-two-forms',
				'post_content' => '[contact-form-7 id="${CF7_POST}"]' . "\\n" . '[contact-form-7 id="${CF7_POST}"]',
				'post_status' => 'publish',
				'post_type' => 'page',
			));
			echo $id;
		`);

		await page.goto(`/?page_id=${pageId}`);
		await page.waitForLoadState('domcontentloaded');

		await expect(page.locator('form input.rip-fp-anchor')).toHaveCount(2);

		const forms = page.locator('form.wpcf7-form');

		for (let index = 0; index < 2; index++) {
			const form = forms.nth(index);
			await form.locator('input[name="your-name"]').fill(`E2E Reader ${index}`);
			await form.locator('input[name="your-email"]').fill(`e2e-reader-${index}@example.com`);
			await form
				.locator('textarea[name="your-message"]')
				.fill(`An ordinary enquiry from form ${index}.`);
			await form.locator('.wpcf7-submit').click();

			await expect(form).toHaveAttribute('data-status', 'sent');
		}

		phpTolerant(`wp_delete_post(${pageId}, true);`);
	});
});
