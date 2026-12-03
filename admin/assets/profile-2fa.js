/* itsMalicious: two-factor authentication section of the WordPress profile screen. */
( function ( $ ) {
	'use strict';
	function esc( s ) {
		return String( s == null ? '' : s ).replace( /&/g, '&amp;' ).replace( /</g, '&lt;' ).replace( />/g, '&gt;' ).replace( /"/g, '&quot;' ).replace( /'/g, '&#39;' );
	}
	function tfa( op, uid, nonce, extra, $out ) {
		$.post( window.itsm2fa.ajax, $.extend( { action: 'itsm_2fa_manage', op: op, user: uid, nonce: nonce }, extra || {} ) ).done( function ( r ) {
			if ( ! r.success ) {
				$out.html( '<p class="itsm-2fa-bad">' + esc( r.data ) + '</p>' );
				return;
			}
			var h = '<p class="itsm-2fa-good">' + esc( r.data.message ) + '</p>';
			if ( r.data.codes ) {
				h += '<pre>' + esc( r.data.codes.join( '\n' ) ) + '</pre>';
			}
			$out.html( h );
			if ( r.data.reload ) {
				setTimeout( function () { location.reload(); }, 1200 );
			}
		} );
	}
	function out( el ) {
		return $( el ).closest( 'td' ).find( '.itsm-2fa-output' );
	}
	$( function () {
		var $wrap = $( '#itsm-2fa' ).next( 'table' );
		$wrap.on( 'click', '.itsm-2fa-activate', function () {
			tfa( 'activate', $( this ).data( 'user' ), $( this ).data( 'nonce' ), { code: $( '#itsm-2fa-code' ).val() }, out( this ) );
		} );
		$wrap.on( 'click', '.itsm-2fa-deactivate', function () {
			if ( window.confirm( window.itsm2fa.confirm ) ) {
				tfa( 'deactivate', $( this ).data( 'user' ), $( this ).data( 'nonce' ), {}, out( this ) );
			}
		} );
		$wrap.on( 'click', '.itsm-2fa-regen', function () {
			tfa( 'regen', $( this ).data( 'user' ), $( this ).data( 'nonce' ), {}, out( this ) );
		} );
		var $qr = $( '#itsm-2fa-qr' );
		if ( $qr.length && ! $qr.children().length ) {
			$qr.html( '<a href="' + esc( $qr.data( 'uri' ) ) + '">' + esc( window.itsm2fa.open ) + '</a>' );
		}
	} );
}( jQuery ) );
