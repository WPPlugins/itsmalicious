/* global ITSM, jQuery */
(function ($) {
	'use strict';

	/* ======================================================================
	   Helpers
	   ====================================================================== */
	function toast(msg, type) {
		var $t = $('#itsm-toast');
		if (!$t.length) { $t = $('<div id="itsm-toast" class="itsm-toast"></div>').appendTo('body'); }
		$t.attr('class', 'itsm-toast itsm-toast-' + (type || 'info')).text(msg).prop('hidden', false).stop(true, true).show();
		clearTimeout($t.data('t'));
		$t.data('t', setTimeout(function () { $t.fadeOut(); }, 4500));
	}
	// Settings printed by wp_localize_script(). The fallback keeps every screen usable even if a page
	// was served without them (the request then fails cleanly instead of throwing).
	var ITSM = window.ITSM || { ajax: window.ajaxurl || '', nonce: '', i18n: {} };
	ITSM.i18n = ITSM.i18n || {};

	/** Reads the fresh ITSM settings (nonce) that WordPress printed into a fetched admin page. */
	function settingsFrom(doc) {
		var el = doc.getElementById('itsm-admin-js-extra');
		var m = el && /var ITSM = (\{[\s\S]*\});/.exec(el.textContent || '');
		if (!m) { return null; }
		try { return JSON.parse(m[1]); } catch (e) { return null; }
	}
	function adoptSettings(fresh) {
		if (fresh && fresh.nonce) { ITSM.nonce = fresh.nonce; ITSM.ajax = fresh.ajax || ITSM.ajax; return true; }
		return false;
	}
	// A screen can stay open (and keep navigating instantly) for longer than a WordPress nonce lives
	// (12-24 h). When admin-ajax answers "-1" the nonce has expired: fetch a fresh one from the
	// current screen and retry the request once.
	var nonceRefresh = null;
	function refreshNonce() {
		if (!nonceRefresh) {
			nonceRefresh = $.Deferred();
			var pending = nonceRefresh;
			fetch(location.href, { credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
				.then(function (r) { return r.text(); })
				.then(function (html) {
					nonceRefresh = null;
					if (adoptSettings(settingsFrom(new DOMParser().parseFromString(html, 'text/html')))) { pending.resolve(); } else { pending.reject(); }
				})
				.catch(function () { nonceRefresh = null; pending.reject(); });
		}
		return nonceRefresh.promise();
	}
	function ajax(action, data) {
		var d = $.Deferred();
		function send() { return $.post(ITSM.ajax, $.extend({ action: 'itsm_' + action, nonce: ITSM.nonce }, data || {})); }
		send().done(d.resolve).fail(function (xhr) {
			var args = arguments;
			if (xhr && xhr.status === 403 && String(xhr.responseText).trim() === '-1') {
				refreshNonce().then(function () { send().done(d.resolve).fail(d.reject); }, function () { d.reject.apply(d, args); });
			} else {
				d.reject.apply(d, args);
			}
		});
		return d.promise();
	}
	// Escapes for HTML text and for quoted attribute values (quotes included).
	function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }
	function safeUrl(u) { u = String(u == null ? '' : u); return /^https?:\/\//i.test(u) ? u : '#'; }
	var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

	/* ======================================================================
	   Instant navigation (AJAX page swaps between plugin screens)
	   ====================================================================== */
	var navCtrl = null;
	function isPluginUrl(href) {
		try {
			var u = new URL(href, location.href);
			if (u.origin !== location.origin || !/\/wp-admin\/admin\.php$/.test(u.pathname)) { return false; }
			return /^itsmalicious(-[a-z-]+)?$/.test(u.searchParams.get('page') || '');
		} catch (e) { return false; }
	}
	function setActiveNav(url) {
		var pg = '';
		try { pg = new URL(url, location.href).searchParams.get('page') || ''; } catch (e) { return; }
		$('.itsm-nav a').each(function () {
			var on = $(this).data('page') === pg;
			$(this).toggleClass('active', on);
			if (on) { this.setAttribute('aria-current', 'page'); } else { this.removeAttribute('aria-current'); }
		});
		// Keep the WordPress sidebar menu in sync too.
		$('#adminmenu .current').removeClass('current');
		$('#adminmenu a[href="admin.php?page=' + pg + '"]').addClass('current').closest('li').addClass('current');
	}
	function swapFromHtml(html, url, opts) {
		opts = opts || {};
		var doc = new DOMParser().parseFromString(html, 'text/html');
		var main = doc.querySelector('.itsm-main');
		if (!main) { return false; }
		resetPage();
		var $main = $('.itsm-main');
		$main.html(main.innerHTML);
		var top = doc.querySelector('.itsm-topbar');
		if (top) { $('.itsm-topbar').replaceWith(document.adoptNode(top)); }
		// Notices: drop the old ones, bring over the new ones.
		$('.itsm-wrap > .notice, .itsm-wrap > .updated, .itsm-wrap > .error').remove();
		var $slot = $('.itsm-notices-slot').empty();
		$(doc.querySelectorAll('#wpbody-content .notice, #wpbody-content .updated, #wpbody-content .error')).each(function () {
			if (!main.contains(this) && !$(this).hasClass('inline')) { $slot.append(document.adoptNode(this)); }
		});
		if (doc.title) { document.title = doc.title; }
		adoptSettings(settingsFrom(doc));
		if (opts.push !== false) { history.pushState({ itsm: 1 }, '', url); } else if (opts.replace) { history.replaceState({ itsm: 1 }, '', url); }
		setActiveNav(url);
		$main.removeClass('is-leaving');
		// A quiet refresh (after an in-place update) keeps the reader where they are.
		var top0 = $('.itsm-wrap').offset().top - 40;
		if (!opts.quiet && window.scrollY > top0) { window.scrollTo({ top: Math.max(0, top0), behavior: reduceMotion ? 'auto' : 'smooth' }); }
		// The new screen is already in place: a problem in one widget must not turn into a full reload.
		try { initPage(!!opts.quiet); } catch (err) { if (window.console) { window.console.error('itsMalicious: screen setup failed', err); } }
		return true;
	}
	function navigate(url, opts) {
		opts = opts || {};
		if (navCtrl) { navCtrl.abort(); }
		var ctrl = ('AbortController' in window) ? new AbortController() : null;
		navCtrl = ctrl;
		$('.itsm-loadbar').addClass('is-active');
		if (!opts.quiet) { $('.itsm-main').addClass('is-leaving'); }
		if (!opts.silent) { setActiveNav(url); }
		// If the server is slow, fall back to a normal page load instead of waiting forever.
		var slow = setTimeout(function () { if (navCtrl === ctrl) { if (ctrl) { ctrl.abort(); } location.href = url; } }, 20000);
		fetch(url, { credentials: 'same-origin', signal: ctrl ? ctrl.signal : undefined, headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-ITSM-Nav': '1' } })
			.then(function (r) { if (!r.ok) { throw new Error('HTTP ' + r.status); } return r.text(); })
			.then(function (html) {
				clearTimeout(slow);
				if (navCtrl !== ctrl) { return; }
				if (!swapFromHtml(html, url, opts)) { location.href = url; return; }
				$('.itsm-loadbar').removeClass('is-active');
				navCtrl = null;
			})
			.catch(function (err) {
				clearTimeout(slow);
				if (err && err.name === 'AbortError') { return; }
				if (window.console) { window.console.warn('itsMalicious: instant navigation failed, loading the page normally', err); }
				location.href = url;
			});
	}
	/** Re-renders the current screen in place. Quiet: no fade, no entrance or count-up animations, no scrolling. */
	function reloadPage(quiet) { navigate(location.href, { push: false, replace: true, silent: true, quiet: quiet === true }); }

	// Coming back to this tab or window (after updating a plugin on the Plugins screen, for example):
	// refresh the Dashboard and Scan screens quietly, so warnings that no longer apply are gone at once.
	var awaySince = 0;
	function wentAway() { if (!awaySince) { awaySince = Date.now(); } }
	function cameBack() {
		var away = awaySince ? Date.now() - awaySince : 0, pg = '';
		awaySince = 0;
		try { pg = new URL(location.href).searchParams.get('page') || ''; } catch (e) { return; }
		if (away > 5000 && (pg === 'itsmalicious' || pg === 'itsmalicious-scan') && $('.itsm-main').length && !navCtrl && !scan.polling && !upd.busy && !upd.queue.length) {
			reloadPage(true);
		}
	}
	document.addEventListener('visibilitychange', function () { if (document.hidden) { wentAway(); } else { cameBack(); } });
	window.addEventListener('blur', wentAway);
	window.addEventListener('focus', cameBack);

	$(document).on('click', '.itsm-wrap a[href], #adminmenu a[href*="page=itsmalicious"], #wpadminbar a[href*="page=itsmalicious"]', function (e) {
		if (e.which !== 1 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || this.target === '_blank' || this.hasAttribute('download')) { return; }
		var href = this.href;
		if (!isPluginUrl(href) || !$('.itsm-main').length) { return; }
		var base = href.split('#')[0];
		if (href.indexOf('#') !== -1 && base === location.href.split('#')[0]) { return; }
		e.preventDefault();
		// Unsaved scan settings: ask before the screen is swapped away.
		if (ssIsDirty() && !confirm(ITSM.i18n.unsaved_leave || 'You have unsaved changes. Leave without saving?')) { return; }
		navigate(href, { push: true });
	});
	window.addEventListener('popstate', function () {
		if ($('.itsm-main').length && isPluginUrl(location.href)) { navigate(location.href, { push: false, silent: false }); }
	});
	// Settings forms save in place: post, then swap in the refreshed screen.
	$(document).on('submit', '.itsm-wrap form.itsm-form', function (e) {
		var form = this;
		if ((form.getAttribute('enctype') || '').indexOf('multipart') !== -1 || !('fetch' in window)) { return; }
		e.preventDefault();
		var $btn = $(form).find('[type="submit"]').prop('disabled', true);
		var fd = new FormData(form);
		$('.itsm-loadbar').addClass('is-active');
		fetch(form.getAttribute('action') || location.href, { method: 'POST', body: fd, credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
			.then(function (r) { return r.text().then(function (html) { return { html: html, url: r.url }; }); })
			.then(function (res) {
				$('.itsm-loadbar').removeClass('is-active');
				if (isPluginUrl(res.url) && swapFromHtml(res.html, res.url, { push: true })) {
					toast(/itsm_result=error/.test(res.url) ? ITSM.i18n.error : (ITSM.i18n.saved || 'Settings saved'), /itsm_result=error/.test(res.url) ? 'error' : 'success');
				} else {
					$btn.prop('disabled', false);
					HTMLFormElement.prototype.submit.call(form);
				}
			})
			.catch(function () { $btn.prop('disabled', false); HTMLFormElement.prototype.submit.call(form); });
	});

	/* ======================================================================
	   One-time delegated handlers (survive AJAX page swaps)
	   ====================================================================== */
	$(document).on('click', '.itsm-notice .itsm-dismiss', function (e) {
		e.preventDefault();
		var $n = $(this).closest('.itsm-notice');
		ajax('dismiss', { key: $n.data('key') });
		$n.fadeOut();
	});
	$(document).on('click', '.itsm-quick-block', function () {
		var ip = $(this).data('ip');
		if (!confirm('Block ' + ip + ' permanently?')) { return; }
		ajax('block_add', { type: 'ip', value: ip, reason: 'Blocked from admin', duration: 0 }).done(function (r) {
			toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error');
		});
	});
	$(document).on('click', '.itsm-unlock', function () {
		var $b = $(this);
		ajax('unlock', { ip: $b.data('ip') }).done(function (r) { toast(r.data.message, 'success'); $b.closest('tr').fadeOut(); });
	});
	$(document).on('click', '.itsm-clear-log', function () {
		if (!confirm('Clear this log?')) { return; }
		ajax('clear_log', { which: $(this).data('which') }).done(function () { reloadPage(); });
	});
	$(document).on('click', '#itsm-test-email', function (e) {
		e.preventDefault();
		ajax('test_email').done(function (r) { toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error'); });
	});
	$(document).on('click', '#itsm-copy-diag', function () {
		var text = '';
		$('#itsm-diag h4').each(function () {
			text += '## ' + $(this).text() + '\n';
			$(this).next('table').find('tr').each(function () { text += $(this).find('th').text() + ': ' + $(this).find('td').text() + '\n'; });
			text += '\n';
		});
		navigator.clipboard.writeText(text).then(function () { toast('Copied', 'success'); });
	});
	// Ripple on primary buttons.
	$(document).on('pointerdown', '.itsm-wrap .button-primary, .itsm-wrap .itsm-btn-accent', function (e) {
		if (reduceMotion) { return; }
		var $b = $(this), off = $b.offset(), r = $('<span class="itsm-ripple"></span>').css({ left: e.pageX - off.left, top: e.pageY - off.top });
		$b.css({ position: 'relative', overflow: 'hidden' }).append(r);
		setTimeout(function () { r.remove(); }, 600);
	});

	/* ---------- Country picker ---------- */
	// Free plan: one country can be selected (the server enforces the same limit when saving).
	function countryLimit($c) {
		var limit = Number($c.data('limit')) || 0;
		var $boxes = $c.find('.itsm-country-grid input');
		var n = $boxes.filter(':checked').length;
		$c.find('.itsm-country-count').text(n);
		if (limit > 0) {
			$boxes.not(':checked').prop('disabled', n >= limit).closest('label').toggleClass('is-locked', n >= limit);
			$c.toggleClass('is-at-limit', n >= limit);
		}
	}
	$(document).on('input', '.itsm-country-filter', function () {
		var q = $(this).val().toLowerCase();
		$(this).closest('.itsm-countries').find('.itsm-country-grid label').each(function () {
			$(this).toggle(!q || $(this).data('name').indexOf(q) !== -1);
		});
	});
	$(document).on('change', '.itsm-country-grid input', function () {
		var $c = $(this).closest('.itsm-countries'), limit = Number($c.data('limit')) || 0;
		if (limit > 0 && this.checked && $c.find('.itsm-country-grid input:checked').length > limit) {
			this.checked = false;
		}
		countryLimit($c);
	});
	$(document).on('click', '.itsm-country-clear', function () {
		var $c = $(this).closest('.itsm-countries');
		$c.find('input').prop('checked', false);
		countryLimit($c);
	});

	/* ---------- Services & Central ---------- */
	function accountBusy($btn, on) {
		$btn.prop('disabled', on).toggleClass('is-busy', on);
	}
	function accountDone(r, $err) {
		var ok = r && r.success, d = r && r.data ? r.data : {}, msg = d.message || (typeof d === 'string' ? d : ITSM.i18n.error);
		toast(msg, ok ? 'success' : 'error');
		if (!ok && $err && $err.length) { $err.text(msg).prop('hidden', false); }
		if (ok) { setTimeout(function () { reloadPage(true); }, 700); }
	}
	$(document).on('click', '#itsm-services-register', function () {
		var $b = $(this), feeds = $('#itsm-register-feeds').is(':checked') ? 1 : 0;
		accountBusy($b, true);
		ajax('services_register', { feeds: feeds }).done(function (r) { accountDone(r, $('#itsm-services-error')); }).fail(function () { toast(ITSM.i18n.error, 'error'); }).always(function () { accountBusy($b, false); });
	});
	$(document).on('click', '#itsm-services-unregister', function () {
		if (!confirm(ITSM.i18n.confirm_unregister || 'Unregister this site from itsmalicious.com?')) { return; }
		var $b = $(this);
		accountBusy($b, true);
		ajax('services_unregister').done(function (r) { accountDone(r, $('#itsm-services-error')); }).fail(function () { toast(ITSM.i18n.error, 'error'); }).always(function () { accountBusy($b, false); });
	});
	$(document).on('click', '#itsm-services-dismiss', function () {
		var $card = $(this).closest('.itsm-welcome-card');
		ajax('services_dismiss').done(function () { $card.slideUp(200, function () { $card.remove(); }); });
	});
	$(document).on('click', '.itsm-enable-checks', function () {
		var $b = $(this), $card = $b.closest('#itsm-checks-optin, #itsm-geo-optin');
		$card.find('button').prop('disabled', true);
		ajax('enable_checks', { which: $b.data('which') }).done(function (r) {
			if (r.success && $b.data('which') === 'geo') { toast(r.data.message, 'success'); $card.slideUp(200, function () { $card.remove(); }); trafficPoll(true); return; }
			toast(r.success ? r.data.message : (r.data && r.data.message ? r.data.message : ITSM.i18n.error), r.success ? 'success' : 'error');
			if (r.success) { setTimeout(function () { reloadPage(true); }, 700); } else { $card.find('button').prop('disabled', false); }
		}).fail(function () { toast(ITSM.i18n.error, 'error'); $card.find('button').prop('disabled', false); });
	});
	$(document).on('click', '.itsm-notice-dismiss', function () {
		var $card = $(this).closest('.itsm-card');
		ajax('dismiss', { key: $(this).data('key') }).always(function () { $card.slideUp(200, function () { $card.remove(); }); });
	});
	$(document).on('click', '#itsm-feeds-refresh', function () {
		var $b = $(this);
		accountBusy($b, true);
		ajax('feeds_refresh').done(function (r) { accountDone(r, $('#itsm-services-error')); }).fail(function () { toast(ITSM.i18n.error, 'error'); }).always(function () { accountBusy($b, false); });
	});
	function connectStep(n, state) {
		var $li = $('#itsm-connect-steps li[data-step="' + n + '"]');
		$li.removeClass('is-active is-done is-error').addClass(state ? 'is-' + state : '');
	}
	$(document).on('click', '#itsm-central-connect', function () {
		var $b = $(this), key = $.trim($('#itsm-connect-key').val()), $err = $('#itsm-central-error');
		if (!key) { $('#itsm-connect-key').focus(); return; }
		$err.prop('hidden', true).text('');
		accountBusy($b, true);
		$('#itsm-connect-steps').addClass('is-running');
		connectStep(1, 'done'); connectStep(2, 'active'); connectStep(3, '');
		ajax('central_connect', { connect_key: key }).done(function (r) {
			if (!r.success) {
				var m = r.data && r.data.message ? r.data.message : (r.data || ITSM.i18n.error);
				connectStep(2, 'error');
				$err.text(m).prop('hidden', false);
				toast(m, 'error');
				accountBusy($b, false);
				return;
			}
			connectStep(2, 'done'); connectStep(3, 'active');
			ajax('central_report').done(function (r2) {
				connectStep(3, r2.success ? 'done' : 'error');
				toast(r2.success ? 'Connected to itsMalicious Central' : (r2.data && r2.data.message ? r2.data.message : ITSM.i18n.error), r2.success ? 'success' : 'error');
				setTimeout(function () { reloadPage(true); }, 1200);
			}).fail(function () { connectStep(3, 'error'); setTimeout(function () { reloadPage(true); }, 1200); });
		}).fail(function () { connectStep(2, 'error'); toast(ITSM.i18n.error, 'error'); accountBusy($b, false); });
	});
	$(document).on('keydown', '#itsm-connect-key', function (e) { if (e.key === 'Enter') { e.preventDefault(); $('#itsm-central-connect').trigger('click'); } });
	$(document).on('click', '#itsm-central-report', function () {
		var $b = $(this);
		accountBusy($b, true);
		ajax('central_report').done(function (r) { accountDone(r, $('#itsm-central-error')); }).fail(function () { toast(ITSM.i18n.error, 'error'); }).always(function () { accountBusy($b, false); });
	});
	$(document).on('click', '#itsm-central-disconnect', function () {
		if (!confirm(ITSM.i18n.confirm_disconnect || 'Disconnect this site from Central?')) { return; }
		var $b = $(this);
		accountBusy($b, true);
		ajax('central_disconnect').done(function (r) { accountDone(r, $('#itsm-central-error')); }).fail(function () { toast(ITSM.i18n.error, 'error'); }).always(function () { accountBusy($b, false); });
	});

	/* ---------- Scan ---------- */
	var scan = { polling: false, feedAfter: 0, feedQueue: [], feedTimer: null, lastPct: 0 };
	function fmtBytes(b) { var u = ['B', 'KB', 'MB', 'GB']; var i = 0; while (b >= 1024 && i < 3) { b /= 1024; i++; } return b.toFixed(i ? 2 : 0) + ' ' + u[i]; }
	function setRing(pct, label, cap) {
		var $r = $('#itsm-ring-progress');
		$r.css('--pct', pct).find('.itsm-ring2-pct').text(label);
		if (cap) { $r.find('.itsm-ring2-cap').text(cap); }
	}
	function drainFeed() {
		if ($('#itsm-feed-pause').is(':checked') || !scan.feedQueue.length || !$('#itsm-scan-feed').length) { scan.feedTimer = null; return; }
		var f = scan.feedQueue.shift();
		var label = f.d || (f.s === 'clean' ? 'Clean' : '');
		var $li = $('<li class="itsm-fs-' + esc(f.s) + '"><span class="itsm-fs-ico"></span><span class="itsm-fs-time">' + esc(f.t) + '</span><span class="itsm-fs-file">' + esc(f.f) + '</span><span class="itsm-fs-detail">' + esc(label) + '</span></li>');
		var $feed = $('#itsm-scan-feed');
		$feed.find('.itsm-fs-empty').remove();
		$feed.prepend($li);
		$feed.children().slice(150).remove();
		scan.feedTimer = setTimeout(drainFeed, scan.feedQueue.length > 40 ? 15 : 60);
	}
	/** Stage chips turn amber while a finished stage still has open findings, and back to green once they are resolved or ignored. */
	function stageWarnings(map) {
		$('#itsm-stages .itsm-step').each(function () {
			var $s = $(this), n = Number(map[$s.data('stage')] || 0), warn = $s.is('.is-warn, .is-done');
			if (!warn) { return; }
			$s.toggleClass('is-warn', n > 0).toggleClass('is-done', n === 0).attr('data-warn', n);
		});
	}
	function setBadge(n) {
		n = Number(n) || 0;
		$('.itsm-issues-new').text(n);
		$('.itsm-nav .itsm-count').text(n).prop('hidden', !n);
		$('#adminmenu .itsm-badge').text(n).toggle(n > 0);
	}
	function applyState(d) {
		$('#itsm-scan-start').prop('hidden', d.running);
		$('#itsm-scan-stop').prop('hidden', !d.running);
		$('.itsm-hero').toggleClass('is-running', !!d.running);
		if (d.running) { $('#itsm-scan-headline').text('Scanning your site…'); $('#itsm-scan-sub').text(d.stage_label ? 'Current stage: ' + d.stage_label : 'Checking every file, post, user and setting one by one.'); }
		$.each(d.stages || {}, function (k, v) {
			var n = d.warnings && d.warnings[k] ? Number(d.warnings[k]) : 0;
			if (v === 'done' && n > 0) { v = 'warn'; }
			$('#itsm-stages .itsm-step[data-stage="' + k + '"]').attr('class', 'itsm-step is-' + v).attr('data-warn', n);
		});
		$.each(d.counts || {}, function (k, v) { $('[data-count="' + k + '"]').text(Number(v).toLocaleString()); });
		if (d.counts && d.counts.bytes !== undefined) { $('[data-bytes]').text(fmtBytes(d.counts.bytes)); }
		if (d.message) { $('#itsm-scan-message').text(d.message); }
		var pct = d.running ? Math.max(scan.lastPct, d.percent || 0) : (d.summary && d.summary.time ? 100 : 0);
		scan.lastPct = d.running ? pct : 0;
		$('#itsm-scan-bar').toggleClass('is-active', !!d.running).find('i').css('width', pct + '%');
		if (d.running) { setRing(pct, pct + '%', 'scanned'); } else if (d.issues) { setRing(100, d.issues['new'] ? d.issues['new'] : '✓', d.issues['new'] ? 'issues' : 'clean'); }
		if (d.feed && d.feed.length) {
			d.feed.forEach(function (f) { if (f.i > scan.feedAfter) { scan.feedQueue.push(f); scan.feedAfter = f.i; } });
			if (!scan.feedTimer) { drainFeed(); }
		}
		if (d.log && d.log.length) {
			$('#itsm-scan-log').text(d.log.map(function (l) { return '[' + l.created_at + '] [' + l.level.toUpperCase() + '] ' + l.message; }).join('\n'));
		}
		if (!d.running && d.html && $('#itsm-issues-wrap').data('status') === 'new') { $('#itsm-issues-wrap').html(d.html); }
		if (d.issues) { setBadge(d.issues['new'] || 0); }
	}
	function step() {
		if (!scan.polling) { return; }
		ajax('scan_step', { feed_after: scan.feedAfter }).done(function (r) {
			if (!r.success) { toast(r.data || ITSM.i18n.error, 'error'); scan.polling = false; return; }
			applyState(r.data);
			if (r.data.running) { setTimeout(step, 250); } else {
				scan.polling = false;
				toast(ITSM.i18n.scan_done, 'success');
				stripAutostart();
				if ($('#itsm-scan').length) { setTimeout(reloadPage, 1500); }
			}
		}).fail(function () { setTimeout(step, 3000); });
	}
	function stripAutostart() {
		// Remove ?autostart=1 from the address so a reload or refresh never starts another scan.
		if (window.history && history.replaceState && /[?&]autostart=1/.test(location.search)) {
			var clean = location.href.replace(/([?&])autostart=1&?/, '$1').replace(/[?&]$/, '');
			history.replaceState(null, '', clean);
		}
	}
	function startScan() {
		stripAutostart();
		$('#itsm-scan-feed').empty(); scan.feedAfter = 0; scan.feedQueue = []; scan.lastPct = 0;
		$('#itsm-stages .itsm-step').attr('class', 'itsm-step is-pending');
		ajax('scan_start').done(function (r) {
			if (!r.success) { toast(r.data, 'error'); return; }
			applyState(r.data);
			scan.polling = true;
			step();
		});
	}
	$(document).on('click', '#itsm-scan-start', startScan);
	$(document).on('click', '#itsm-scan-stop', function () { scan.polling = false; ajax('scan_stop').done(function (r) { applyState(r.data); toast('Scan stopped'); }); });
	$(document).on('change', '#itsm-feed-pause', function () { if (!$(this).is(':checked') && !scan.feedTimer) { drainFeed(); } });
	$(document).on('click', '#itsm-log-toggle', function (e) { e.preventDefault(); var $l = $('#itsm-scan-log'); $l.prop('hidden', !$l.prop('hidden')); $(this).text($l.prop('hidden') ? 'Show full log' : 'Hide log'); });
	$(document).on('click', '.itsm-toggle-details', function () {
		$(this).closest('.itsm-issue').find('.itsm-issue-details').prop('hidden', function (i, v) { return !v; });
	});
	$(document).on('click', '.itsm-act', function () {
		var $b = $(this), $i = $b.closest('.itsm-issue'), op = $b.data('op');
		if ($b.data('confirm') && !confirm(ITSM.i18n[$b.data('confirm')])) { return; }
		$i.addClass('itsm-busy');
		ajax('issue_action', { id: $i.data('id'), op: op }).done(function (r) {
			if (r.success) {
				toast(r.data.message, 'success');
				$i.slideUp(200, function () { $(this).remove(); if (!$('.itsm-issue').length) { reloadPage(); } });
				setBadge(r.data.issues['new'] || 0);
				stageWarnings(r.data.warnings || {});
			} else { toast(r.data, 'error'); $i.removeClass('itsm-busy'); }
		}).fail(function () { toast(ITSM.i18n.error, 'error'); $i.removeClass('itsm-busy'); });
	});
	$(document).on('click', '.itsm-bulk-btn', function () {
		if (!confirm(ITSM.i18n.confirm_bulk)) { return; }
		var $b = $(this).prop('disabled', true);
		ajax('bulk_action', { op: $b.data('op') }).done(function (r) { toast(r.data.message, 'success'); setTimeout(reloadPage, 600); });
	});
	$(document).on('click', '#itsm-reset-ignored', function () { ajax('reset_ignored').done(function (r) { toast(r.data.message, 'success'); setTimeout(reloadPage, 600); }); });

	/* ---------- One-click updates (plugins and themes) ---------- */
	// Updates run one at a time, like on the Plugins screen. WordPress reports nothing while it downloads
	// and installs, so the bar eases toward 95% and completes only when the server confirms the new version.
	var upd = { queue: [], busy: false, changed: false, failed: false };
	function updKey($b) { return String($b.data('kind')) + ':' + String($b.data('item')); }
	function updGroup(key) { return $('.itsm-update').filter(function () { return updKey($(this)) === key; }); }
	function updPct($g, pct) {
		$g.find('.itsm-upd-pct').text(typeof pct === 'number' ? Math.round(pct) + '%' : '');
		$g.find('.itsm-upd-fill').css('width', (typeof pct === 'number' ? pct : 0) + '%');
	}
	function updPaint($g, state, text, pct) {
		var busy = state === 'queued' || state === 'updating';
		$g.removeClass('is-queued is-updating is-done is-failed').addClass('is-' + state).attr('aria-disabled', busy || state === 'done' ? 'true' : null);
		if (text) { $g.find('.itsm-upd-text').text(text); }
		updPct($g, pct);
		$g.closest('.itsm-issue, .itsm-upd-row').toggleClass('itsm-updating', busy);
	}
	function updAllButton() {
		var keys = {};
		$('#itsm-issues-wrap .itsm-update').not('.is-done, .is-queued, .is-updating').each(function () { keys[updKey($(this))] = 1; });
		var n = Object.keys(keys).length;
		$('.itsm-update-all').prop('hidden', n < 2).find('span').text('(' + n + ')');
	}
	function tween(from, to, step) {
		if (reduceMotion || from === to) { step(to); return; }
		var start = null;
		function tick(ts) {
			if (!start) { start = ts; }
			var p = Math.min(1, (ts - start) / 1000);
			step(from + (to - from) * (1 - Math.pow(1 - p, 3)));
			if (p < 1) { requestAnimationFrame(tick); }
		}
		requestAnimationFrame(tick);
	}
	/** Moves the security score (dashboard ring, scan chip) to its new value. */
	function showScore(to) {
		var $ring = $('.itsm-score .itsm-ring');
		if ($ring.length) {
			var $n = $ring.children('span'), from = parseInt($n.text(), 10);
			tween(isNaN(from) ? to : from, to, function (v) { $n.text(Math.round(v)); $ring.css('--pct', Math.round(v)); });
			$ring.closest('.itsm-score').removeClass('itsm-ok itsm-warn itsm-bad').addClass(to >= 90 ? 'itsm-ok' : (to >= 60 ? 'itsm-warn' : 'itsm-bad'));
		}
		$('.itsm-score-chip').each(function () {
			var $c = $(this), from = parseInt($c.text(), 10);
			tween(isNaN(from) ? to : from, to, function (v) { $c.text(Math.round(v) + '%'); });
		});
	}
	function updQueue($b) {
		var key = updKey($b), $g = updGroup(key);
		if ($g.is('.is-queued, .is-updating, .is-done')) { return; }
		$g.closest('.itsm-issue, .itsm-upd-row').find('.itsm-upd-error').remove();
		upd.queue.push(key);
		updPaint($g, 'queued', ITSM.i18n.upd_queued || 'Waiting…', null);
		updNext();
	}
	function updNext() {
		if (upd.busy) { return; }
		var key = upd.queue.shift();
		if (!key) { updSettle(); return; }
		var $g = updGroup(key);
		if (!$g.length) { updNext(); return; }
		upd.busy = true;
		var $b = $g.first(), $row = $b.closest('.itsm-issue'), pct = 0;
		updPaint($g, 'updating', ITSM.i18n.upd_running || 'Updating…', 0);
		var timer = setInterval(function () { pct = Math.min(95, pct + Math.max(0.05, (95 - pct) * 0.03)); updPct($g, pct); }, 120);
		var data = $row.length && $row.data('id') ? { id: $row.data('id') } : { kind: $b.data('kind'), item: $b.data('item') };
		ajax('update_item', data).done(function (r) {
			clearInterval(timer);
			if (r && r.success) { updDone($g, r.data || {}); } else { updFail($g, r ? r.data : null); }
		}).fail(function () {
			clearInterval(timer);
			// A proxy can drop a long request while WordPress still finishes the update: let the screen show the result.
			updFail($g, { message: ITSM.i18n.upd_lost || 'Checking whether the update finished…', recheck: true });
		}).always(function () { upd.busy = false; updNext(); });
	}
	/** Keeps WordPress's own update counters (admin menu, toolbar) in step after an update made here. */
	function wpCounts(c) {
		if (!c) { return; }
		var total = Number(c.total) || 0;
		[['update-core.php', '.update-count', total], ['plugins.php', '.plugin-count', Number(c.plugins) || 0], ['themes.php', '.theme-count', Number(c.themes) || 0]].forEach(function (x) {
			$('#adminmenu a[href="' + x[0] + '"] .update-plugins').each(function () { this.className = this.className.replace(/count-\d+/, 'count-' + x[2]); }).find(x[1]).text(x[2]);
		});
		$('#wp-admin-bar-updates .ab-label').text(total);
		if (!total) { $('#wp-admin-bar-updates').remove(); }
	}
	function updDone($g, d) {
		upd.changed = true;
		updPct($g, 100); // let the bar visibly reach the end before it turns into the result
		setTimeout(function () { updPaint($g, 'done', d.label || 'Updated', null); }, 300);
		toast((d.message || '') + (d.score_note ? ' ' + d.score_note : ''), 'success');
		wpCounts(d.wp_counts);
		if (d.issues) {
			var n = Number(d.issues['new']) || 0;
			setBadge(n);
			if ($('#itsm-ring-progress').length && !scan.polling) { setRing(100, n ? n : '✓', n ? 'issues' : 'clean'); $('#itsm-scan-counters [data-count="issues"]').text(n); }
		}
		if (typeof d.score === 'number') { showScore(d.score); }
		// Collapse every issue the update cleared: the "needs an upgrade" warning and any vulnerability it fixed.
		var ids = d.resolved || [];
		setTimeout(function () {
			ids.forEach(function (id) { $('.itsm-issue[data-id="' + Number(id) + '"]').slideUp(260, function () { $(this).remove(); }); });
		}, 900);
	}
	function updFail($g, d) {
		d = d && typeof d === 'object' ? d : { message: d };
		var msg = d.message || ITSM.i18n.error;
		if (d.recheck) { upd.changed = true; } else { upd.failed = true; }
		updPaint($g, 'failed', ITSM.i18n.upd_retry || 'Try again', null);
		toast(msg, 'error');
		$g.each(function () {
			var $row = $(this).closest('.itsm-issue, .itsm-upd-row'), $box = $row.find('.itsm-issue-main');
			$row.find('.itsm-upd-error').remove();
			var $e = $('<p class="itsm-upd-error" role="alert"></p>').text(String(msg).replace(/([^.!?…])\s*$/, '$1.'));
			if (d.url) { $e.append(' ', $('<a></a>').attr('href', d.url).text(d.link || d.url)); }
			($box.length ? $box : $row).append($e);
		});
	}
	function updSettle() {
		var changed = upd.changed, failed = upd.failed;
		upd.changed = false;
		upd.failed = false;
		updAllButton();
		// Refresh quietly so headline, counts and cards agree, unless an error message is waiting to be read.
		if (changed && !failed) { setTimeout(function () { if (!upd.busy && !upd.queue.length) { reloadPage(true); } }, 1800); }
	}
	$(document).on('click', '.itsm-update', function (e) { e.preventDefault(); updQueue($(this)); });
	$(document).on('click', '.itsm-update-all', function () {
		var seen = {};
		var $todo = $('#itsm-issues-wrap .itsm-update').not('.is-done, .is-queued, .is-updating').filter(function () {
			var k = updKey($(this));
			if (seen[k]) { return false; }
			seen[k] = 1;
			return true;
		});
		if (!$todo.length || !confirm(String(ITSM.i18n.confirm_upd_all || 'Update %d plugins and themes now?').replace('%d', $todo.length))) { return; }
		$(this).prop('hidden', true);
		$todo.each(function () { updQueue($(this)); });
	});

	/* ---------- Firewall ---------- */
	$(document).on('click', '#itsm-waf-learning', function () { ajax('waf_learning').done(function (r) { toast(r.data.message, 'success'); setTimeout(reloadPage, 800); }); });

	/* ---------- Blocking ---------- */
	$(document).on('change', 'input[name="itsm_block_type"]', function () {
		var t = $(this).val();
		$('.itsm-blockform [class*="itsm-bf-"]').each(function () { $(this).prop('hidden', !$(this).hasClass('itsm-bf-' + t)); });
	});
	$(document).on('click', '#itsm-block-add', function () {
		var t = $('input[name="itsm_block_type"]:checked').val();
		var data = { type: t, reason: $('#itsm-b-reason').val(), duration: $('#itsm-b-duration').val() };
		if (t === 'ip' || t === 'range') { data.value = $('#itsm-b-value').val(); }
		if (t === 'country') { data.value = $('#itsm-b-country').val(); }
		if (t === 'pattern') { data.value = $('#itsm-b-pip').val(); data.hostname = $('#itsm-b-host').val(); data.ua = $('#itsm-b-ua').val(); data.referer = $('#itsm-b-ref').val(); }
		ajax('block_add', data).done(function (r) {
			toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error');
			if (r.success) { setTimeout(reloadPage, 600); }
		});
	});
	$(document).on('click', '.itsm-block-remove', function () {
		var $r = $(this).closest('tr');
		ajax('block_remove', { id: $(this).data('id') }).done(function (r) { toast(r.data.message, 'success'); $r.fadeOut(); });
	});

	/* ---------- Live traffic ---------- */
	var traffic = { lastId: 0, timer: null, tick: null, busy: false };
	function ago(ts, now) {
		var d = Math.max(0, now - ts);
		if (d < 5) { return 'just now'; }
		if (d < 60) { return d + 's ago'; }
		if (d < 3600) { return Math.floor(d / 60) + 'm ago'; }
		if (d < 86400) { return Math.floor(d / 3600) + 'h ago'; }
		return Math.floor(d / 86400) + 'd ago';
	}
	function kindBadge(r) {
		if (r.kind === 'human') { return '<span class="itsm-kind itsm-kind-human" title="Browser confirmed by the beacon' + (r.cached ? ' (page served from cache)' : '') + '">Human</span>'; }
		if (r.kind === 'verified') { return '<span class="itsm-kind itsm-kind-verified" title="Search engine crawler: identity confirmed by reverse DNS, never auto-blocked">' + esc(r.type === 'google' && !/Google/.test(r.browser) ? 'Googlebot' : r.browser) + ' <span class="itsm-tick">&#10003;</span> verified</span>'; }
		if (r.kind === 'fake') { return '<span class="itsm-kind itsm-kind-fake" title="Claims to be a search engine crawler but reverse DNS proves it is not">fake ' + esc(r.browser) + '</span>'; }
		if (r.kind === 'bot') { return '<span class="itsm-kind itsm-kind-bot" title="Self-declared crawler (not a verified search engine)">Bot</span>'; }
		return '<span class="itsm-kind itsm-kind-unverified" title="Looks like a browser but never ran the page">Unverified</span>';
	}
	function deviceIcon(d) {
		if (d === 'mobile') { return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/></svg>'; }
		if (d === 'tablet') { return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="2" width="16" height="20" rx="2"/><path d="M11 18h2"/></svg>'; }
		if (d === 'bot') { return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="8" width="16" height="12" rx="2"/><path d="M12 8V4M8 14h.01M16 14h.01"/></svg>'; }
		return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="14" rx="2"/><path d="M8 21h8"/></svg>';
	}
	function trafficRow(r, now) {
		var cls = 'itsm-a-' + esc(r.action);
		var st = r.status >= 500 ? 'itsm-bad' : (r.status >= 400 ? 'itsm-warn' : (r.status >= 300 ? '' : 'itsm-ok'));
		return '<div class="itsm-tr itsm-new itsm-tr-' + esc(r.kind) + '" data-id="' + Number(r.id) + '" data-ts="' + Number(r.ts) + '" data-cc="' + esc(r.country || '') + '" data-type="' + esc(r.type || '') + '">' +
			'<div><div class="itsm-tr-time" title="' + esc(r.time) + '"><span class="itsm-tr-ago">' + esc(ago(Number(r.ts), now)) + '</span> · ' + esc(r.time.split(', ')[1] || r.time) + '</div>' +
			'<div class="itsm-tr-ip"><strong>' + esc(r.ip) + '</strong>' + (r.country ? ' <span class="itsm-tr-cc" title="' + esc(r.country_name || r.country) + '">' + esc((r.flag ? r.flag + ' ' : '') + (r.country_name || r.country)) + '</span>' : '') + '</div>' +
			'<div class="itsm-tr-sub">' + kindBadge(r) + ' <span class="itsm-tr-dev" title="' + esc(r.ua) + '">' + deviceIcon(r.device) + ' ' + esc(r.browser) + (r.os ? ' · ' + esc(r.os) : '') + '</span>' + (r.user ? '<br><span class="itsm-tr-user">' + esc(r.user) + '</span>' : '') + '</div></div>' +
			'<div><div class="itsm-tr-url"><span class="itsm-tr-method">' + esc(r.method) + '</span> <a href="' + esc(safeUrl(r.url)) + '" target="_blank" rel="noopener">' + esc(r.path || r.url) + '</a> <span class="itsm-pill ' + st + '">' + esc(r.status) + '</span>' + (r.cached ? ' <span class="itsm-pill" title="Served by a page cache or CDN; recorded by the beacon">cached</span>' : '') + '</div>' +
			(r.referer ? '<div class="itsm-tr-sub">From: ' + esc(r.referer) + '</div>' : '') +
			'<div class="itsm-tr-action ' + cls + '">' + esc(String(r.action || '').replace('_', ' ')) + (r.reason ? ' — ' + esc(r.reason) : '') + '</div></div>' +
			'<div>' + (r.blocked ? '<span class="itsm-pill itsm-bad">blocked</span>' : (r.kind === 'bot' || r.kind === 'fake' || r.action !== 'allowed' ? '<button class="button button-small itsm-quick-block" data-ip="' + esc(r.ip) + '">Block IP</button>' : '')) + ' <a class="button button-small" href="admin.php?page=itsmalicious-tools&tab=whois&q=' + encodeURIComponent(r.ip) + '&_itsm_nav=' + encodeURIComponent(ITSM.nav || '') + '">Whois</a></div></div>';
	}
	function trafficStats(st) {
		if (!st) { return; }
		$.each(st, function (k, v) { $('#itsm-tf-stats [data-stat="' + k + '"]').text(Number(v).toLocaleString()); });
	}
	function trafficTick() {
		var now = Math.floor(Date.now() / 1000);
		$('#itsm-traffic .itsm-tr').each(function () { $(this).find('.itsm-tr-ago').text(ago(Number($(this).data('ts')), now)); });
	}
	function trafficPoll(reset) {
		var $tf = $('#itsm-traffic');
		if (!$tf.length) { clearInterval(traffic.timer); clearInterval(traffic.tick); return; }
		if (traffic.busy) { return; }
		if (reset) { traffic.lastId = 0; $tf.html('<p class="itsm-muted">Loading…</p>'); }
		traffic.busy = true;
		ajax('traffic_poll', { filter: $('#itsm-tf-filter').val(), type: $('#itsm-tf-type').val(), ip: $('#itsm-tf-ip').val(), after: traffic.lastId }).done(function (r) {
			if (!r.success || !$('#itsm-traffic').length) { return; }
			var d = r.data, now = d.now || Math.floor(Date.now() / 1000), html = '';
			(d.rows || []).forEach(function (x) { html += trafficRow(x, now); });
			if (traffic.lastId === 0) { $tf.html(html || '<p class="itsm-muted">No traffic matches the filter yet. Open the site in a private window to see a live visitor appear here.</p>'); }
			else if (html) { $tf.find('p.itsm-muted').remove(); $tf.prepend(html); }
			(d.updated || []).forEach(function (x) {
				var $old = $tf.find('.itsm-tr[data-id="' + Number(x.id) + '"]');
				if ($old.length && (!$old.hasClass('itsm-tr-' + x.kind) || String($old.attr('data-type') || '') !== String(x.type || '') || String($old.data('cc') || '') !== String(x.country || ''))) { $old.replaceWith($(trafficRow(x, now)).removeClass('itsm-new').addClass('itsm-upgraded')); }
			});
			if (d.rows && d.rows.length) { traffic.lastId = Math.max(traffic.lastId, d.rows[0].id); }
			// d.limit > 0 keeps only the newest entries on screen; 0 = full history.
			var keep = Number(d.limit) > 0 ? Number(d.limit) : 300;
			$tf.find('.itsm-tr').slice(keep).remove();
			trafficStats(d.stats);
			$('#itsm-tf-updated').text(new Date().toLocaleTimeString());
		}).always(function () { traffic.busy = false; });
	}
	function trafficSchedule() {
		clearInterval(traffic.timer); clearInterval(traffic.tick);
		var live = $('#itsm-tf-live').is(':checked');
		$('#itsm-tf-indicator').toggleClass('is-paused', !live);
		if (live) { traffic.timer = setInterval(function () { trafficPoll(false); }, 3000); }
		traffic.tick = setInterval(trafficTick, 1000);
	}
	$(document).on('change', '#itsm-tf-filter, #itsm-tf-type, #itsm-tf-ip', function () { trafficPoll(true); });
	$(document).on('click', '#itsm-tf-refresh', function () { trafficPoll(true); });
	$(document).on('change', '#itsm-tf-live', trafficSchedule);

	/* ---------- Whois ---------- */
	function whois() {
		var q = $('#itsm-whois-q').val();
		if (!q) { return; }
		$('#itsm-whois-out').prop('hidden', false).text(ITSM.i18n.working);
		ajax('whois', { q: q }).done(function (r) { $('#itsm-whois-out').text(r.success ? r.data : r.data); });
	}
	$(document).on('click', '#itsm-whois-btn', whois);
	$(document).on('keydown', '#itsm-whois-q', function (e) { if (e.key === 'Enter') { whois(); } });

	/* ---------- Quarantine / undo / reference ---------- */
	$(document).on('click', '.itsm-q-act', function () {
		var op = $(this).data('op');
		if (op === 'purge' && !confirm('Permanently delete? This cannot be undone.')) { return; }
		ajax('quarantine_action', { op: op, id: $(this).data('id') }).done(function (r) { toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error'); if (r.success) { setTimeout(reloadPage, 600); } });
	});
	$(document).on('click', '.itsm-undo-db', function () {
		var $r = $(this).closest('tr');
		ajax('undo', { op: 'db', id: $(this).data('id') }).done(function (r) { toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error'); if (r.success) { $r.find('td').eq(3).html('<span class="itsm-pill">Undone</span>'); $r.find('button').remove(); } });
	});
	$(document).on('click', '.itsm-undo-all', function () {
		var h = $(this).data('hours');
		if (!confirm('Undo every database change itsMalicious made in the last ' + h + ' hours and remove its .htaccess rules? Deleted files are not put back by the plugin; download their copies from Quarantine if you need them.')) { return; }
		ajax('undo', { op: 'all_since', hours: h }).done(function (r) { toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error'); if (r.success) { setTimeout(reloadPage, 1200); } });
	});
	$(document).on('click', '.itsm-ref-del', function () {
		var $r = $(this).closest('tr');
		ajax('reference_delete', { file: $(this).data('file') }).done(function (r) { toast(r.data.message, 'success'); $r.fadeOut(); });
	});

	/* ---------- Content Guard ---------- */
	$(document).on('click', '#itsm-cg-scan', function () {
		var $out = $('#itsm-cg-results').html('<p>' + esc(ITSM.i18n.working) + '</p>'), after = 0, hits = [], home = [];
		function go() {
			ajax('cg_scan', { after: after }).done(function (r) {
				if (!r.success) { $out.html('<p>' + esc(r.data) + '</p>'); return; }
				if (r.data.home) { home = r.data.home; }
				hits = hits.concat(r.data.hits); after = r.data.last;
				$out.html('<p>' + esc(ITSM.i18n.working) + ' ' + Number(hits.length) + ' hits so far…</p>');
				if (!r.data.done) { go(); } else { render(); }
			});
		}
		function render() {
			var h = '';
			if (home.length) {
				h += '<h4>Homepage sources</h4>';
				home.forEach(function (x) {
					h += '<div class="itsm-cg-row"><div><strong>' + esc(x.label) + '</strong><div class="itsm-kw">' + esc(x.keywords.join(', ')) + ' (' + Number(x.count) + ')</div></div><div class="itsm-cg-actions"><button class="button button-primary itsm-cg-act" data-op="clean_source" data-source="' + esc(x.source) + '" data-sid="' + esc(x.id) + '">Remove keywords</button></div></div>';
				});
			}
			h += '<h4>Posts & pages (' + hits.length + ')</h4>';
			if (!hits.length) { h += '<p class="itsm-muted">No gambling keywords found in posts.</p>'; }
			hits.forEach(function (x) {
				h += '<div class="itsm-cg-row" data-id="' + Number(x.id) + '"><div><strong>' + esc(x.title || '(no title)') + '</strong> <span class="itsm-pill">' + esc(x.post_type) + ' · ' + esc(x.status) + '</span>' + (x.is_front ? ' <span class="itsm-pill itsm-warn">homepage</span>' : '') + '<div class="itsm-kw">' + esc(x.keywords.join(', ')) + ' (' + Number(x.count) + ')</div></div><div class="itsm-cg-actions"><a class="button" target="_blank" href="' + esc(safeUrl(x.edit)) + '">Edit</a><button class="button button-primary itsm-cg-act" data-op="clean" data-id="' + Number(x.id) + '">Remove keywords</button>' + (x.is_front ? '' : '<button class="button itsm-cg-act" data-op="trash" data-id="' + Number(x.id) + '">Trash</button><button class="button itsm-danger itsm-cg-act" data-op="delete" data-id="' + Number(x.id) + '">Delete</button>') + '</div></div>';
			});
			$out.html(h);
		}
		go();
	});
	$(document).on('click', '.itsm-cg-act', function () {
		var $b = $(this), op = $b.data('op');
		if ((op === 'delete' || op === 'trash') && !confirm(ITSM.i18n.confirm_post)) { return; }
		ajax('cg_action', { op: op, id: $b.data('id'), source: $b.data('source'), sid: $b.data('sid') }).done(function (r) {
			toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error');
			if (r.success) { $b.closest('.itsm-cg-row').fadeOut(); }
		});
	});
	$(document).on('click', '#itsm-cg-sweep', function () {
		if (!confirm('Run the automatic clean-up now using the settings below?')) { return; }
		var $b = $(this).prop('disabled', true);
		ajax('cg_sweep').done(function (r) { toast(r.data.message, 'success'); $b.prop('disabled', false); });
	});
	$(document).on('click', '#itsm-cg-test-btn', function () {
		ajax('cg_action', { op: 'test', text: $('#itsm-cg-test').val() }).done(function (r) {
			$('#itsm-cg-test-out').html('<p><strong>' + esc(r.data.message) + '</strong></p><p>Cleaned result:</p><pre class="itsm-pre">' + esc(r.data.cleaned) + '</pre>');
		});
	});


	/* ---------- Scan settings (profile cards, option groups, scheduling, unsaved indicator) ---------- */
	// Everything here is additive: the form still posts itsm[...] fields to itsm_save_options exactly as before.
	var ss = { baseline: '', submitting: false };
	function ssForm() { return $('#itsm-scan-settings form.itsm-form'); }
	function ssSerialize($f) { return $f.length ? $f.serialize() : ''; }
	function ssIsDirty() { var $f = ssForm(); return $f.length > 0 && ss.baseline !== '' && ssSerialize($f) !== ss.baseline; }
	function ssPresets() {
		var $p = $('#itsm-profiles');
		try { return $p.length ? (JSON.parse($p.attr('data-presets') || '{}') || {}) : {}; } catch (e) { return {}; }
	}
	function ssInput(key) { return $('#itsm_' + key); }
	/** Paints the dirty state into the sticky save bar. */
	function ssDirty() {
		var $bar = $('#itsm-scan-settings .itsm-savebar');
		if (!$bar.length) { return; }
		var dirty = ssIsDirty(), $t = $bar.find('.itsm-savebar-text');
		$bar.toggleClass('is-dirty', dirty);
		$t.text(dirty ? ($t.data('dirty') || 'Unsaved changes') : ($t.data('clean') || 'All changes saved'));
		$bar.find('.itsm-savebar-reset').prop('hidden', !dirty);
	}
	/** "x of y on" counters in the group headers (locked rows do not count). */
	function ssCounts() {
		$('#itsm-scan-settings .itsm-optgroup').each(function () {
			var $on = $(this).find('.itsm-panel-meta [data-on]');
			if (!$on.length) { return; }
			$on.text($(this).find('.itsm-optrow-toggle input[type="checkbox"]').not(':disabled').filter(':checked').length);
		});
	}
	function ssPaintProfiles() {
		$('#itsm-profiles .itsm-profile-card').each(function () { $(this).toggleClass('is-selected', $(this).find('input').prop('checked')); });
	}
	/** A profile card was chosen: preview what that profile switches on and off (disabled rows are left alone). */
	function ssApplyProfile(type) {
		var p = ssPresets()[type];
		if (!p) { return; }
		$.each(p, function (key, v) {
			var $i = ssInput(key);
			if ($i.length && $i.is(':checkbox') && !$i.prop('disabled')) { $i.prop('checked', !!Number(v)); }
		});
	}
	/** A single check changed: when the toggles no longer match the chosen profile, the profile becomes Custom. */
	function ssDetectProfile() {
		var $radios = $('#itsm-profiles input[type="radio"]'), cur = $radios.filter(':checked').val(), p = ssPresets()[cur];
		if (!cur || cur === 'custom' || !p) { return; }
		var match = true;
		$.each(p, function (key, v) {
			var $i = ssInput(key);
			if ($i.length && $i.is(':checkbox') && !$i.prop('disabled') && $i.prop('checked') !== !!Number(v)) { match = false; return false; }
		});
		if (!match) { $radios.filter('[value="custom"]').prop('checked', true); ssPaintProfiles(); }
	}
	/** Shows the day / hour rows only for the schedules that use them and keeps the header label current. */
	function ssSchedule() {
		var $sel = $('#itsm-schedule input[name="itsm[scan_schedule]"]:checked'), v = $sel.val() || '';
		$('#itsm-schedule [data-show-for]').each(function () {
			var list = String($(this).data('show-for')).split(/\s+/);
			$(this).prop('hidden', list.indexOf(v) === -1);
		});
		$('#itsm-schedule .itsm-choice').each(function () { $(this).toggleClass('is-selected', $(this).find('input').prop('checked')); });
		$('#itsm-schedule .itsm-chip').each(function () { $(this).toggleClass('is-on', $(this).find('input').prop('checked')); });
		if ($sel.length && $sel.data('label')) { $('#itsm-schedule-current b').text($sel.data('label')); }
	}
	$(document).on('change', '#itsm-profiles input[type="radio"]', function () {
		ssPaintProfiles();
		if (this.value !== 'custom') { ssApplyProfile(this.value); }
		ssCounts(); ssDirty();
	});
	$(document).on('change', '#itsm-scan-settings .itsm-optrow input, #itsm-scan-settings .itsm-optrow select, #itsm-scan-settings .itsm-optrow textarea', function () {
		var key = $(this).closest('.itsm-optrow').data('key'), presets = ssPresets();
		if (presets.standard && Object.prototype.hasOwnProperty.call(presets.standard, key)) { ssDetectProfile(); }
		ssCounts(); ssDirty();
	});
	$(document).on('change', '#itsm-schedule input', function () { ssSchedule(); ssDirty(); });
	$(document).on('input', '#itsm-scan-settings input, #itsm-scan-settings textarea', ssDirty);
	$(document).on('click', '.itsm-savebar-reset', function () {
		var f = ssForm()[0];
		if (!f) { return; }
		f.reset();
		ssPaintProfiles(); ssSchedule(); ssCounts(); ssDirty();
		toast(ITSM.i18n.discarded || 'Changes discarded.', 'info');
	});
	// The save bar belongs to the form: a successful save swaps the screen and ssInit() takes a fresh baseline.
	$(document).on('submit', '#itsm-scan-settings form.itsm-form', function () { ss.submitting = true; });
	window.addEventListener('beforeunload', function (e) {
		if (ss.submitting || !ssIsDirty()) { return; }
		e.preventDefault();
		e.returnValue = '';
	});
	function ssInit() {
		var $f = ssForm();
		ss.submitting = false;
		if (!$f.length) { ss.baseline = ''; return; }
		ssPaintProfiles(); ssSchedule(); ssCounts();
		ss.baseline = ssSerialize($f);
		ssDirty();
		// Collapsed / open state of each group is remembered per browser.
		var saved = {};
		try { saved = JSON.parse(localStorage.getItem('itsm_scan_groups') || '{}') || {}; } catch (e) { saved = {}; }
		$f.find('details[data-remember]').each(function () {
			var el = this, id = $(el).data('remember');
			if (Object.prototype.hasOwnProperty.call(saved, id)) { el.open = !!saved[id]; }
			$(el).on('toggle', function () {
				saved[id] = el.open;
				try { localStorage.setItem('itsm_scan_groups', JSON.stringify(saved)); } catch (e2) { /* private mode */ }
			});
		});
	}
	/** Ring gauges ease from empty to their value on first paint; quiet refreshes keep them still. */
	function gauges(quiet) {
		$('.itsm-gauge[data-pct]').each(function () {
			var el = this, pct = Number(el.getAttribute('data-pct')) || 0;
			if (quiet || reduceMotion) { el.style.setProperty('--pct', pct); return; }
			el.style.setProperty('--pct', 0);
			requestAnimationFrame(function () { requestAnimationFrame(function () { el.style.setProperty('--pct', pct); }); });
		});
	}

	/* ======================================================================
	   Per-screen setup — runs on load and after every instant navigation
	   ====================================================================== */
	function countUp($el) {
		var raw = String($el.text()).trim(), n = parseFloat(raw.replace(/[^0-9.]/g, ''));
		if (reduceMotion || isNaN(n) || !/^[0-9][0-9,.]*$/.test(raw)) { return; }
		var start = null, dur = 900, sep = raw.indexOf(',') !== -1;
		function fmt(v) { v = Math.round(v); return sep ? v.toLocaleString() : String(v); }
		function tick(ts) {
			if (!start) { start = ts; }
			var p = Math.min(1, (ts - start) / dur), e = 1 - Math.pow(1 - p, 3);
			$el.text(fmt(n * e));
			if (p < 1) { requestAnimationFrame(tick); } else { $el.text(raw); }
		}
		requestAnimationFrame(tick);
	}
	function resetPage() {
		clearInterval(traffic.timer); clearInterval(traffic.tick); traffic.timer = null; traffic.tick = null; traffic.lastId = 0; traffic.busy = false;
		clearTimeout(scan.feedTimer); scan.feedTimer = null; scan.feedQueue = [];
	}
	function initPage(quiet) {
		if (quiet) {
			$('.itsm-main > *').addClass('is-settled');
		} else {
			// Release the entrance animation once it has played so the browser repaints normally.
			$('.itsm-main > *').removeClass('is-settled').one('animationend', function () { $(this).addClass('is-settled'); });
		}
		// Data tables scroll horizontally on small screens.
		$('.itsm-wrap table.widefat').each(function () {
			if (!$(this).parent().hasClass('itsm-table-scroll')) { $(this).wrap('<div class="itsm-table-scroll"></div>'); }
		});
		if (quiet) {
			$('.itsm-bars .itsm-bar i').css('animation', 'none');
		} else {
			$('.itsm-stat .itsm-big, .itsm-hero-stats b[data-count], .itsm-ring > span, .itsm-ring2-pct').each(function () { countUp($(this)); });
			$('.itsm-bars .itsm-bar i').each(function (i) { this.style.animationDelay = (i * 40) + 'ms'; });
		}
		updAllButton();
		$('.itsm-countries[data-limit]').each(function () { countryLimit($(this)); });
		gauges(quiet);
		ssInit();

		var $scan = $('#itsm-scan');
		if ($scan.length) {
			stripAutostart();
			if ($scan.data('running') === 1) { if (!scan.polling) { scan.polling = true; step(); } }
			else if ($scan.data('autostart') === 1 && !scan.polling) { startScan(); }
		}
		if ($('#itsm-traffic').length) { trafficPoll(true); trafficSchedule(); }
		if ($('#itsm-whois-q').val()) { whois(); }
	}
	$(function () {
		if (history.replaceState && $('.itsm-main').length) { history.replaceState({ itsm: 1 }, '', location.href); }
		initPage();
	});

	/* ---------- Database tables ---------- */
	function tablesAction(action, data, $btn) {
		$btn.prop('disabled', true);
		ajax(action, data).done(function (r) {
			toast(r.success ? r.data.message : r.data, r.success ? 'success' : 'error');
			if (r.success) { setTimeout(function () { location.reload(); }, 1200); } else { $btn.prop('disabled', false); }
		}).fail(function () { toast('Request failed. Please try again.', 'error'); $btn.prop('disabled', false); });
	}
	$(document).on('click', '.itsm-tables-drop', function () {
		var $b = $(this), t = $b.data('table');
		if (!confirm('Back up and drop the table ' + t + ' (' + $b.data('rows') + ' rows)?\n\nA compressed copy is written to the plugin data folder and checked first; the table is only dropped when the copy is complete. You can restore it from the Backups list below.')) { return; }
		tablesAction('tables_drop', { table: t }, $b);
	});
	$(document).on('click', '.itsm-tables-restore', function () {
		var $b = $(this);
		if (!confirm('Restore the table ' + $b.data('table') + ' from this backup?')) { return; }
		tablesAction('tables_restore', { file: $b.data('file') }, $b);
	});
	$(document).on('click', '.itsm-tables-delete', function () {
		var $b = $(this);
		if (!confirm('Delete this backup of ' + $b.data('table') + ' for good? The table cannot be restored from it afterwards.')) { return; }
		tablesAction('tables_delete_backup', { file: $b.data('file') }, $b);
	});
})(jQuery);
