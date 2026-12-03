/*
 * itsMalicious Live Traffic beacon.
 * Tells this site that a browser rendered the page, so visits served from a cache are counted and people can be
 * told apart from bots. It sends the page address and the referrer to this site only
 * (admin-ajax.php, action itsm_beacon); nothing goes to any other server.
 */
( function () {
	try {
		var cfg = window.itsmLiveTraffic;
		if ( ! cfg || ! cfg.url ) {
			return;
		}
		var p = new URLSearchParams();
		p.set( 'action', 'itsm_beacon' );
		p.set( 't', cfg.nonce );
		p.set( 'u', location.href );
		p.set( 'r', document.referrer || '' );
		if ( navigator.sendBeacon ) {
			navigator.sendBeacon( cfg.url, p );
		} else {
			var x = new XMLHttpRequest();
			x.open( 'POST', cfg.url, true );
			x.send( p );
		}
	} catch ( e ) {}
}() );
