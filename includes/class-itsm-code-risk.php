<?php
/**
 * Behaviour analysis of PHP source: what would this file do if it were requested or included?
 *
 * Signatures recognise malware somebody has seen before. This class looks at the code itself, token by token
 * (PHP's own tokenizer, so comments, odd spacing and string tricks do not hide anything), and answers two
 * questions:
 *
 *  1. Does anything run when the file is loaded, or does it only declare classes / functions / data?
 *  2. Does the code do what a backdoor does: request input reaching eval(), a command function or include,
 *     decoded or assembled text being executed, uploads being saved?
 *
 * Values are followed through variables inside one function at a time. Nothing is executed and nothing is
 * changed: the source is only read.
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ITSM_Code_Risk {

	/** Request data an attacker controls. */
	const INPUT = array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES' );

	/** Functions that run a command or a string as code. */
	const EXEC = array( 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'create_function' );

	/** Functions that call whatever name they are given as their first argument. */
	const CALL_FIRST = array( 'call_user_func', 'call_user_func_array', 'array_map', 'register_shutdown_function', 'register_tick_function', 'ob_start', 'forward_static_call', 'forward_static_call_array', 'set_error_handler', 'set_exception_handler', 'spl_autoload_register' );

	/** Functions whose callback is the second argument. */
	const CALL_SECOND = array( 'array_filter', 'array_walk', 'array_walk_recursive', 'usort', 'uasort', 'uksort', 'array_reduce', 'preg_replace_callback', 'iterator_apply' );

	/** Functions that turn an encoded string back into its content. */
	const DECODE = array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'strrev', 'convert_uudecode', 'hex2bin' );

	/** Functions that create or change files. */
	const WRITE = array( 'file_put_contents', 'fwrite', 'fputs', 'copy', 'rename', 'unlink', 'chmod', 'touch', 'symlink', 'rmdir', 'mkdir' );

	/** Functions that talk to another server. */
	const NET = array( 'curl_exec', 'curl_init', 'curl_multi_exec', 'fsockopen', 'pfsockopen', 'stream_socket_client', 'mail' );

	/** Wrapping a request value in one of these leaves a number or a yes/no, not something that can be run. */
	const HARMLESS = array( 'absint', 'intval', 'floatval', 'boolval', 'isset', 'empty', 'count', 'strlen', 'is_array', 'is_string', 'is_numeric', 'is_int', 'in_array', 'array_key_exists', 'wp_verify_nonce', 'check_admin_referer', 'check_ajax_referer', 'md5', 'sha1', 'crc32', 'hash', 'wp_hash', 'filter_var' );

	/** Source longer than this is analysed up to this point and reported as only partly analysed. */
	const MAX_BYTES = 524288;

	/**
	 * Analyse PHP source.
	 *
	 * @param string $code File content.
	 * @return array {
	 *     known:     false when nothing could be decided (no tokenizer, unreadable content, far too many tokens).
	 *     truncated: true when the file is larger than MAX_BYTES and only its first part was analysed.
	 *     runs:      'none' (nothing executes on load), 'data' (only returns or defines literal data) or 'code'.
	 *     strong:    backdoor behaviour found by following values through variables (list of strings).
	 *     direct:    the strictest subset, used for files anywhere on the site: request input written directly
	 *                inside eval(), assert(), a command function, backticks or include.
	 *     uploads:   further findings that matter where code does not belong, such as the uploads folder.
	 *     caps:      capabilities found (exec, eval, write, net, decode, upload, input, include, varfunc, payload, layered, recon).
	 * }
	 */
	public static function analyze( $code ) {
		$out = array( 'known' => false, 'truncated' => false, 'runs' => 'code', 'strong' => array(), 'direct' => array(), 'uploads' => array(), 'caps' => array() );
		if ( ! function_exists( 'token_get_all' ) || ! is_string( $code ) ) {
			return $out;
		}
		if ( 0 === strncmp( $code, "\xEF\xBB\xBF", 3 ) ) {
			$code = substr( $code, 3 ); // a byte order mark is not output worth reporting
		}
		if ( strlen( $code ) > self::MAX_BYTES ) {
			$code             = substr( $code, 0, self::MAX_BYTES );
			$out['truncated'] = true;
		}
		// Short tags are code on servers that allow them, whatever this server's own setting is.
		if ( false !== strpos( $code, '<?' ) ) {
			$code = (string) preg_replace( '/<\?(?!php|=|xml)/i', '<?php ', $code );
		}
		$raw = @token_get_all( $code ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unfinished or broken source is exactly what must still be read
		if ( ! is_array( $raw ) || count( $raw ) > 400000 ) {
			return $out;
		}
		$out['known'] = true;

		// Significant tokens only: array( id, text ). One-character tokens use the character as id.
		$t        = array();
		$seen_php = false;
		$prefix   = '';
		$skip     = array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_CLOSE_TAG );
		foreach ( $raw as $tok ) {
			if ( ! is_array( $tok ) ) {
				$t[] = array( $tok, $tok );
				continue;
			}
			if ( T_HALT_COMPILER === $tok[0] ) {
				break; // PHP stops reading the file here; what follows is data
			}
			if ( T_OPEN_TAG === $tok[0] ) {
				$seen_php = true;
				continue;
			}
			if ( T_OPEN_TAG_WITH_ECHO === $tok[0] ) {
				$seen_php = true;
				$t[]      = array( T_ECHO, 'echo' );
				continue;
			}
			if ( T_INLINE_HTML === $tok[0] ) {
				if ( ! $seen_php ) {
					$prefix .= $tok[1];
				}
				if ( '' !== trim( $tok[1] ) ) {
					$t[] = array( T_INLINE_HTML, 'H' );
				}
				continue;
			}
			if ( in_array( $tok[0], $skip, true ) ) {
				continue;
			}
			$t[] = array( $tok[0], $tok[1] );
		}
		unset( $raw );
		$n = count( $t );

		$tid = function ( $name ) {
			return defined( $name ) ? constant( $name ) : -1;
		};
		$t_attribute = $tid( 'T_ATTRIBUTE' );
		$t_readonly  = $tid( 'T_READONLY' );
		$t_enum      = $tid( 'T_ENUM' );
		$t_fn        = $tid( 'T_FN' );
		$t_nullsafe  = $tid( 'T_NULLSAFE_OBJECT_OPERATOR' );
		$t_name_fq   = $tid( 'T_NAME_FULLY_QUALIFIED' );
		$t_name_q    = $tid( 'T_NAME_QUALIFIED' );
		$t_name_rel  = $tid( 'T_NAME_RELATIVE' );
		$name_ids    = array( T_STRING, $t_name_fq, $t_name_q, $t_name_rel );
		$member_ops  = array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, $t_nullsafe );

		/* ---------- 1. What runs when the file is loaded? ---------- */
		$top       = array();
		$stack     = array();
		$in_decl   = 0;
		$pending   = false;
		$declared  = array(); // functions this file declares itself
		$has_ns    = false;
		$decl_ids  = array( T_CLASS, T_INTERFACE, T_TRAIT, $t_enum );
		$modifiers = array( T_ABSTRACT, T_FINAL, $t_readonly );
		for ( $i = 0; $i < $n; $i++ ) {
			list( $id, $text ) = $t[ $i ];
			$prev = $i > 0 ? $t[ $i - 1 ][0] : null;
			$next = $i + 1 < $n ? $t[ $i + 1 ][0] : null;
			if ( $id === $t_attribute ) { // #[Attribute( ... )]
				$depth = 1;
				for ( $i++; $i < $n && $depth > 0; $i++ ) {
					if ( '[' === $t[ $i ][0] ) {
						$depth++;
					} elseif ( ']' === $t[ $i ][0] ) {
						$depth--;
					}
				}
				$i--;
				continue;
			}
			if ( 0 === $in_decl && ! $pending ) {
				// "namespace X;", "namespace X {", "use X;", "use function f;", "declare(strict_types=1);": nothing runs.
				if ( T_NAMESPACE === $id && T_NS_SEPARATOR !== $next ) {
					$has_ns = true;
					for ( $i++; $i < $n && ';' !== $t[ $i ][0] && '{' !== $t[ $i ][0]; $i++ ) {
						continue;
					}
					if ( $i < $n && '{' === $t[ $i ][0] ) {
						$stack[] = 'ns';
					}
					continue;
				}
				if ( ( T_USE === $id && ')' !== $prev ) || T_DECLARE === $id ) {
					for ( $i++; $i < $n && ';' !== $t[ $i ][0]; $i++ ) {
						continue;
					}
					continue;
				}
			}
			if ( in_array( $id, $decl_ids, true ) && T_NEW !== $prev && T_DOUBLE_COLON !== $prev && ( T_STRING === $next || '{' === $next ) ) {
				$pending = true;
				continue;
			}
			if ( T_FUNCTION === $id && T_USE !== $prev ) {
				$j = $i + 1;
				if ( $j < $n && '&' === $t[ $j ][1] ) {
					$j++;
				}
				if ( $j < $n && '(' !== $t[ $j ][0] && T_VARIABLE !== $t[ $j ][0] && preg_match( '/^[a-zA-Z_\x80-\xff][\w\x80-\xff]*$/', $t[ $j ][1] ) ) {
					if ( 0 === $in_decl ) {
						$declared[ strtolower( $t[ $j ][1] ) ] = true;
					}
					$pending = true;
					continue;
				}
			}
			if ( '{' === $id || T_CURLY_OPEN === $id || T_DOLLAR_OPEN_CURLY_BRACES === $id ) {
				if ( $pending && '{' === $id ) {
					$stack[] = 'decl';
					$in_decl++;
					$pending = false;
					continue;
				}
				$stack[] = 'block';
			} elseif ( '}' === $id ) {
				$kind = array_pop( $stack );
				if ( 'decl' === $kind ) {
					$in_decl--;
					continue;
				}
				if ( 'ns' === $kind ) {
					continue;
				}
			}
			if ( $pending ) {
				if ( ';' === $id ) {
					$pending = false; // a declaration without a body
				}
				continue; // header of a declaration (name, extends, parameters)
			}
			if ( 0 === $in_decl && ! in_array( $id, $modifiers, true ) ) {
				$top[] = $t[ $i ];
			}
		}
		$out['runs'] = self::what_runs( $top );
		if ( '' !== trim( $prefix ) && $seen_php && preg_match( '/^\s*(GIF8[79]a|\x89PNG|\xFF\xD8\xFF|%PDF|PK\x03\x04|BM)/', $prefix ) ) {
			$out['strong'][] = __( 'PHP code behind an image or archive header (the file pretends to be something else)', 'itsmalicious' );
		}

		/* ---------- 2. What does the code do? ---------- */
		$taint   = array(); // variable => 'input' | 'decoded' | 'assembled'
		$scopes  = array(); // saved variable marks of the enclosing functions
		$braces  = array();
		$fn_next = false;
		$caps    = array();
		$strong  = array();
		$direct  = array();
		$uploads = array();
		$over    = false; // an argument list was too long to read completely

		$is_call = function ( $i ) use ( &$t, $n, $member_ops ) {
			if ( $i + 1 >= $n || '(' !== $t[ $i + 1 ][0] ) {
				return false;
			}
			if ( $i + 3 < $n && T_ELLIPSIS === $t[ $i + 2 ][0] && ')' === $t[ $i + 3 ][0] ) {
				return false; // strlen( ... ): a reference to the function, not a call
			}
			$k = $i - 1;
			if ( $k >= 0 && '&' === $t[ $k ][1] ) {
				$k--;
			}
			$prev = $k >= 0 ? $t[ $k ][0] : null;
			$near = $i > 0 ? $t[ $i - 1 ][0] : null;
			return T_FUNCTION !== $prev && T_NEW !== $prev && ! in_array( $near, $member_ops, true );
		};
		// Tokens of the argument list whose "(" follows position $i, or (statement mode) up to the end of the statement.
		$span = function ( $i, $statement = false ) use ( &$t, $n, &$over ) {
			$depth = 0;
			$out   = array();
			for ( $j = $i + 1; $j < $n; $j++ ) {
				if ( $j > $i + 800 ) {
					$over = true;
					break;
				}
				$id = $t[ $j ][0];
				if ( $j === $i + 1 && '(' === $id && ! $statement ) {
					$depth++;
					continue;
				}
				if ( '(' === $id || '[' === $id || '{' === $id ) {
					$depth++;
				} elseif ( ')' === $id || ']' === $id || '}' === $id ) {
					$depth--;
					if ( $depth < 0 || ( 0 === $depth && ! $statement && ')' === $id ) ) {
						break;
					}
				} elseif ( ( ';' === $id || ( ',' === $id && $statement ) ) && $depth <= 0 ) {
					break;
				}
				$out[] = $t[ $j ];
			}
			return $out;
		};
		// Top-level arguments of a call as lists of tokens.
		$split = function ( array $toks ) {
			$args  = array( array() );
			$depth = 0;
			foreach ( $toks as $tok ) {
				if ( '(' === $tok[0] || '[' === $tok[0] || '{' === $tok[0] ) {
					$depth++;
				} elseif ( ')' === $tok[0] || ']' === $tok[0] || '}' === $tok[0] ) {
					$depth--;
				} elseif ( ',' === $tok[0] && 0 === $depth ) {
					$args[] = array();
					continue;
				}
				$args[ count( $args ) - 1 ][] = $tok;
			}
			return $args;
		};
		/*
		 * What an expression carries: 'input' (request data), 'decoded' (output of a decoding function or a long
		 * encoded literal), 'assembled' (a function name glued together from fragments or chr() calls), or ''.
		 * Also reports whether request input is written right there (not carried in through a variable).
		 */
		$carries = function ( array $toks ) use ( &$taint, $name_ids, &$declared, &$has_ns ) {
			$kind     = '';
			$literal  = false;
			$depth    = 0;   // inside [ ... ]: an array index, not the value itself
			$harmless = 0;   // inside absint( ... ) and the like
			$h_stack  = array();
			$only_lit = true;
			$has_dot  = false;
			$joined   = '';
			$chr      = array();
			$count    = count( $toks );
			$rank     = array( '' => 0, 'assembled' => 1, 'decoded' => 2, 'input' => 3 );
			for ( $k = 0; $k < $count; $k++ ) {
				$tok = $toks[ $k ];
				$id  = $tok[0];
				$new = '';
				if ( '[' === $id ) {
					$depth++;
					continue;
				}
				if ( ']' === $id ) {
					$depth--;
					continue;
				}
				if ( '(' === $id ) {
					$h_stack[] = 0;
					continue;
				}
				if ( ')' === $id ) {
					if ( array_pop( $h_stack ) ) {
						$harmless--;
					}
					continue;
				}
				if ( '.' === $id ) {
					$has_dot = true;
					continue;
				}
				if ( T_VARIABLE === $id ) {
					$only_lit = false;
					$is_input = in_array( $tok[1], self::INPUT, true );
					if ( $harmless > 0 || ( $depth > 0 && ! $is_input ) ) {
						continue; // $handlers[ $tab ]: the index chooses among values written in the code
					}
					if ( $is_input ) {
						$new = 'input';
						if ( 0 === $depth ) {
							$literal = true;
						}
					} elseif ( isset( $taint[ $tok[1] ] ) ) {
						$new = $taint[ $tok[1] ];
					}
				} elseif ( in_array( $id, $name_ids, true ) && isset( $toks[ $k + 1 ] ) && '(' === $toks[ $k + 1 ][0] ) {
					$only_lit = false;
					$name     = strtolower( (string) substr( strrchr( '\\' . $tok[1], '\\' ), 1 ) );
					if ( isset( $toks[ $k + 2 ], $toks[ $k + 3 ] ) && T_ELLIPSIS === $toks[ $k + 2 ][0] && ')' === $toks[ $k + 3 ][0] ) {
						continue; // strrev( ... ) names the function, it does not call it
					}
					if ( in_array( $name, self::HARMLESS, true ) || 0 === strpos( $name, 'is_' ) ) {
						$h_stack[] = 1;
						$harmless++;
						$k++; // its "(" is consumed here
						continue;
					}
					if ( $harmless > 0 || ( $has_ns && isset( $declared[ $name ] ) ) ) {
						continue;
					}
					if ( in_array( $name, self::DECODE, true ) ) {
						$new = 'decoded';
					} elseif ( 'chr' === $name && isset( $toks[ $k + 2 ] ) ) {
						$chr[] = T_LNUMBER === $toks[ $k + 2 ][0] ? chr( (int) intval( $toks[ $k + 2 ][1], 0 ) & 255 ) : '?';
					} elseif ( in_array( $name, array( 'getallheaders', 'apache_request_headers' ), true ) ) {
						$new     = 'input';
						$literal = true;
					} elseif ( 'file_get_contents' === $name && isset( $toks[ $k + 2 ] ) && T_CONSTANT_ENCAPSED_STRING === $toks[ $k + 2 ][0] && false !== stripos( $toks[ $k + 2 ][1], 'php://input' ) ) {
						$new     = 'input';
						$literal = true;
					}
				} elseif ( T_CONSTANT_ENCAPSED_STRING === $id ) {
					if ( $harmless > 0 || $depth > 0 ) {
						continue;
					}
					$joined .= substr( $tok[1], 1, -1 );
					if ( self::looks_encoded( $tok[1] ) ) {
						$new = 'decoded';
					}
				} elseif ( T_LNUMBER !== $id ) {
					$only_lit = false;
				}
				if ( '' !== $new && $rank[ $new ] > $rank[ $kind ] ) {
					$kind = $new;
				}
			}
			// A function name put together from pieces: 'sys' . 'tem', or chr(115) . chr(121) ...
			$names = array_merge( self::EXEC, self::DECODE, array( 'eval', 'assert', 'call_user_func', 'call_user_func_array', 'file_put_contents', 'move_uploaded_file' ) );
			if ( '' === $kind && $only_lit && $has_dot && in_array( strtolower( $joined ), $names, true ) ) {
				$kind = 'assembled';
			}
			if ( '' === $kind && count( $chr ) >= 3 ) {
				$word = strtolower( implode( '', $chr ) );
				if ( in_array( $word, $names, true ) || false !== strpos( $word, '?' ) ) {
					$kind = 'assembled';
				}
			}
			return array( $kind, $literal );
		};
		$why_run = array(
			/* translators: %s: PHP function or construct */
			'input'     => __( 'request input is run as code or as a command (%s)', 'itsmalicious' ),
			/* translators: %s: PHP function or construct */
			'decoded'   => __( 'decoded text is run as code or as a command (%s)', 'itsmalicious' ),
			/* translators: %s: PHP function or construct */
			'assembled' => __( 'text assembled at run time is run as code or as a command (%s)', 'itsmalicious' ),
		);

		for ( $i = 0; $i < $n; $i++ ) {
			list( $id, $text ) = $t[ $i ];
			$next = $i + 1 < $n ? $t[ $i + 1 ][0] : null;
			$prev = $i > 0 ? $t[ $i - 1 ][0] : null;

			// Each named function has its own variables; a closure sees the ones around it.
			if ( T_FUNCTION === $id ) {
				$j = $i + 1;
				if ( $j < $n && '&' === $t[ $j ][1] ) {
					$j++;
				}
				$fn_next = ( $j < $n && '(' !== $t[ $j ][0] ) ? 'named' : 'closure';
				continue;
			}
			if ( '{' === $id || T_CURLY_OPEN === $id || T_DOLLAR_OPEN_CURLY_BRACES === $id ) {
				if ( 'named' === $fn_next && '{' === $id ) {
					$scopes[] = $taint;
					$taint    = array();
					$braces[] = 'fn';
				} else {
					$braces[] = 'b';
				}
				if ( '{' === $id ) {
					$fn_next = false;
				}
				continue;
			}
			if ( '}' === $id ) {
				if ( 'fn' === array_pop( $braces ) ) {
					$taint = $scopes ? array_pop( $scopes ) : array();
				}
				continue;
			}
			if ( ';' === $id && 'named' === $fn_next ) {
				$fn_next = false; // abstract or interface method: no body
			}

			if ( T_VARIABLE === $id ) {
				if ( in_array( $text, self::INPUT, true ) ) {
					$caps['input'] = true;
				}
				if ( '=' === $next ) {
					list( $kind ) = $carries( $span( $i + 1, true ) );
					if ( '' !== $kind ) {
						$taint[ $text ] = $kind;
					} else {
						unset( $taint[ $text ] ); // a fresh, ordinary value
					}
				} elseif ( T_CONCAT_EQUAL === $next ) {
					list( $kind ) = $carries( $span( $i + 1, true ) );
					if ( 'input' === $kind || ( '' !== $kind && ! isset( $taint[ $text ] ) ) ) {
						$taint[ $text ] = $kind;
					}
				}
				// $name( ... ) or $name['key']( ... ): a function chosen at run time.
				$call_at = $i + 1;
				$steps   = 0;
				while ( $call_at < $n && '[' === $t[ $call_at ][0] && $steps < 600 ) {
					$depth = 0;
					for ( ; $call_at < $n && $steps < 600; $call_at++, $steps++ ) {
						if ( '[' === $t[ $call_at ][0] ) {
							$depth++;
						} elseif ( ']' === $t[ $call_at ][0] ) {
							$depth--;
							if ( 0 === $depth ) {
								$call_at++;
								break;
							}
						}
					}
				}
				if ( $call_at < $n && '(' === $t[ $call_at ][0] && '$this' !== $text && T_NEW !== $prev && ! in_array( $prev, $member_ops, true ) && T_FUNCTION !== $prev ) {
					$kind = in_array( $text, self::INPUT, true ) ? 'input' : ( isset( $taint[ $text ] ) ? $taint[ $text ] : '' );
					if ( 'input' === $kind ) {
						$strong[] = __( 'calls a function whose name comes from the request', 'itsmalicious' );
					} elseif ( '' !== $kind ) {
						$strong[] = __( 'calls a function whose name is decoded or assembled at run time', 'itsmalicious' );
					} else {
						$caps['varfunc'] = true;
					}
				}
				continue;
			}
			if ( T_FOREACH === $id ) {
				$src = array();
				$dst = array();
				$as  = false;
				foreach ( $span( $i ) as $tok ) {
					if ( T_AS === $tok[0] ) {
						$as = true;
					} elseif ( $as ) {
						$dst[] = $tok;
					} else {
						$src[] = $tok;
					}
				}
				list( $kind ) = $carries( $src );
				foreach ( $dst as $tok ) {
					if ( T_VARIABLE === $tok[0] ) {
						if ( '' !== $kind ) {
							$taint[ $tok[1] ] = $kind;
						} else {
							unset( $taint[ $tok[1] ] );
						}
					}
				}
				continue;
			}
			if ( '`' === $id ) {
				$strong[] = __( 'runs a shell command (backticks)', 'itsmalicious' );
				for ( $i++; $i < $n && '`' !== $t[ $i ][0]; $i++ ) {
					if ( T_VARIABLE === $t[ $i ][0] && in_array( $t[ $i ][1], self::INPUT, true ) ) {
						$direct[] = __( 'request input is run as a shell command (backticks)', 'itsmalicious' );
					}
				}
				continue;
			}
			$is_member = in_array( $prev, $member_ops, true ) || T_FUNCTION === $prev || ( $i > 1 && '&' === $t[ $i - 1 ][1] && T_FUNCTION === $t[ $i - 2 ][0] );
			if ( T_EVAL === $id && ! $is_member ) {
				$caps['eval']       = true;
				list( $kind, $lit ) = $carries( $span( $i ) );
				if ( '' !== $kind ) {
					$strong[] = sprintf( $why_run[ $kind ], 'eval' );
				}
				if ( $lit ) {
					$direct[] = sprintf( $why_run['input'], 'eval' );
				}
				continue;
			}
			if ( in_array( $id, array( T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ), true ) && ! $is_member ) {
						$was_over           = $over;
				$toks               = $span( $i, true );
				list( $kind, $lit ) = $carries( $toks );
				if ( $over && ! $was_over && isset( $caps['input'] ) ) {
					$strong[] = __( 'request input in an include expression too long to follow', 'itsmalicious' );
				}
				$remote             = false;
				$has_var            = false;
				foreach ( $toks as $k => $tok ) {
					if ( T_CONSTANT_ENCAPSED_STRING === $tok[0] && preg_match( '#^[\'"](https?|ftp|php|data|expect|zip|phar)://#i', $tok[1], $m ) ) {
						$own    = 'phar' === strtolower( $m[1] ) && isset( $toks[ $k + 2 ] ) && in_array( $toks[ $k + 2 ][0], array( T_FILE, T_DIR ), true );
						$remote = $remote || ! $own;
					}
					if ( T_VARIABLE === $tok[0] ) {
						$has_var = true;
					}
				}
				if ( $lit ) {
					$direct[] = __( 'the request chooses which file is included', 'itsmalicious' );
				}
				if ( 'input' === $kind ) {
					$strong[] = __( 'the request chooses which file is included', 'itsmalicious' );
				} elseif ( $remote ) {
					$strong[] = __( 'includes code from a remote address or a stream wrapper', 'itsmalicious' );
				} elseif ( 'decoded' === $kind ) {
					$uploads[] = __( 'includes a file whose path is decoded at run time', 'itsmalicious' );
				} elseif ( $has_var ) {
					$caps['include'] = true;
				}
				continue;
			}
			if ( T_CONSTANT_ENCAPSED_STRING === $id || T_ENCAPSED_AND_WHITESPACE === $id ) {
				if ( self::looks_encoded( $text ) ) {
					$caps['payload'] = true;
				}
				if ( false !== stripos( $text, 'php://input' ) ) {
					$caps['input'] = true;
				}
				// 'system'( ... ): a call through a string written in the code.
				if ( T_CONSTANT_ENCAPSED_STRING === $id && '(' === $next ) {
					$lit_name = strtolower( substr( $text, 1, -1 ) );
					if ( in_array( $lit_name, self::EXEC, true ) || 'assert' === $lit_name ) {
						$caps['exec'] = true;
						$strong[]     = sprintf( $why_run['assembled'], $lit_name );
					} else {
						$caps['varfunc'] = true;
					}
				}
				continue;
			}
			if ( ! in_array( $id, $name_ids, true ) || ! $is_call( $i ) ) {
				continue;
			}
			$name = strtolower( (string) substr( strrchr( '\\' . $text, '\\' ), 1 ) );
			if ( $has_ns && isset( $declared[ $name ] ) && false === strpos( $text, '\\' ) ) {
				continue; // a function of that name declared in this namespace, not PHP's
			}
			if ( in_array( $name, self::EXEC, true ) ) {
				$caps['exec']       = true;
				list( $kind, $lit ) = $carries( $span( $i ) );
				if ( '' !== $kind ) {
					$strong[] = sprintf( $why_run[ $kind ], $name );
				}
				if ( $lit ) {
					$direct[] = sprintf( $why_run['input'], $name );
				}
			} elseif ( 'assert' === $name ) {
				// assert( is_int( $x ) ) is a normal check; assert( $string ) runs the string as code.
				$args  = $span( $i );
				$first = isset( $args[0] ) ? $args[0][0] : null;
				if ( T_VARIABLE === $first || T_CONSTANT_ENCAPSED_STRING === $first || '"' === $first ) {
					list( $kind, $lit ) = $carries( $args );
					if ( '' !== $kind ) {
						$strong[] = sprintf( $why_run[ $kind ], 'assert' );
					}
					if ( $lit ) {
						$direct[] = sprintf( $why_run['input'], 'assert' );
					}
				}
			} elseif ( in_array( $name, self::CALL_FIRST, true ) || in_array( $name, self::CALL_SECOND, true ) ) {
				$args = $split( $span( $i ) );
				$pos  = in_array( $name, self::CALL_SECOND, true ) ? 1 : 0;
				$cb   = isset( $args[ $pos ] ) ? $args[ $pos ] : array();
				if ( ! $cb || in_array( $cb[0][0], array( T_FUNCTION, $t_fn, T_STATIC, T_ARRAY, '[' ), true ) ) {
					continue; // no callback, a closure, or array( $object, 'method' ) written in the code
				}
				list( $kind ) = $carries( $cb );
				$lit_name     = 1 === count( $cb ) && T_CONSTANT_ENCAPSED_STRING === $cb[0][0] ? strtolower( substr( $cb[0][1], 1, -1 ) ) : '';
				if ( 'input' === $kind ) {
					/* translators: %s: PHP function name */
					$strong[] = sprintf( __( 'the request chooses which function is called (%s)', 'itsmalicious' ), $name );
				} elseif ( '' !== $kind ) {
					/* translators: %s: PHP function name */
					$strong[] = sprintf( __( 'calls a function whose name is decoded or assembled at run time (%s)', 'itsmalicious' ), $name );
				} elseif ( in_array( $lit_name, self::EXEC, true ) || 'assert' === $lit_name || 'eval' === $lit_name ) {
					/* translators: %s: PHP function name */
					$strong[] = sprintf( __( 'runs a command or code through a callback (%s)', 'itsmalicious' ), $lit_name );
				}
			} elseif ( in_array( $name, self::DECODE, true ) ) {
				$caps['decode'] = true;
				foreach ( $span( $i ) as $tok ) {
					if ( in_array( $tok[0], $name_ids, true ) && in_array( strtolower( ltrim( $tok[1], '\\' ) ), self::DECODE, true ) ) {
						$caps['layered'] = true; // gzinflate( base64_decode( ... ) )
					}
				}
			} elseif ( 'move_uploaded_file' === $name ) {
				$caps['upload'] = true;
			} elseif ( in_array( $name, self::WRITE, true ) || 'fopen' === $name ) {
				$args = $split( $span( $i ) );
				if ( 'fopen' === $name ) {
					$mode = isset( $args[1][0] ) && T_CONSTANT_ENCAPSED_STRING === $args[1][0][0] ? strtolower( substr( $args[1][0][1], 1, -1 ) ) : '?';
					if ( '' !== $mode && 'r' === $mode[0] && false === strpos( $mode, '+' ) ) {
						continue; // opened for reading
					}
				}
				$caps['write'] = true;
				$kinds         = array();
				foreach ( $args as $arg ) {
					list( $k ) = $carries( $arg );
					$kinds[]   = $k;
				}
				if ( in_array( 'input', $kinds, true ) && in_array( $name, array( 'file_put_contents', 'fwrite', 'fputs', 'fopen', 'copy', 'rename' ), true ) ) {
					/* translators: %s: PHP function name */
					$uploads[] = sprintf( __( 'request input is written to a file (%s)', 'itsmalicious' ), $name );
				} elseif ( in_array( 'decoded', $kinds, true ) && in_array( $name, array( 'file_put_contents', 'fwrite', 'fputs' ), true ) ) {
					/* translators: %s: PHP function name */
					$uploads[] = sprintf( __( 'decoded text is written to a file (%s)', 'itsmalicious' ), $name );
				}
			} elseif ( in_array( $name, self::NET, true ) ) {
				$caps['net'] = true;
			} elseif ( 'preg_replace' === $name || 'preg_filter' === $name || 'mb_ereg_replace' === $name || 'mb_eregi_replace' === $name ) {
				$args = $split( $span( $i ) );
				$a0   = isset( $args[0] ) ? $args[0] : array();
				if ( 0 === strpos( $name, 'mb_' ) ) {
					$opt = isset( $args[3] ) && 1 === count( $args[3] ) && T_CONSTANT_ENCAPSED_STRING === $args[3][0][0] ? substr( $args[3][0][1], 1, -1 ) : '';
					if ( false !== strpos( $opt, 'e' ) ) {
						$strong[] = __( 'runs matched text as PHP code (the "e" option of a replace function)', 'itsmalicious' );
					}
				} elseif ( 1 === count( $a0 ) && T_CONSTANT_ENCAPSED_STRING === $a0[0][0] ) {
					$rx    = substr( $a0[0][1], 1, -1 );
					$delim = '' !== $rx ? $rx[0] : '';
					$end   = '' !== $delim ? strrpos( $rx, strtr( $delim, '([{<', ')]}>' ) ) : false;
					$mods  = $end ? substr( $rx, $end + 1 ) : '';
					if ( $end && '' !== $mods && ! ctype_alnum( $delim ) && preg_match( '/^[imsxADSUXJue]+$/', $mods ) && false !== strpos( $mods, 'e' ) ) {
						$strong[] = __( 'runs matched text as PHP code (the "e" option of a replace function)', 'itsmalicious' );
					}
				} elseif ( $a0 ) {
					list( $kind ) = $carries( $a0 );
					if ( 'input' === $kind ) {
						$uploads[] = __( 'the request supplies the pattern of preg_replace (can run code on old PHP)', 'itsmalicious' );
					}
				}
			} elseif ( 'extract' === $name || 'import_request_variables' === $name || 'parse_str' === $name ) {
				$args = $split( $span( $i ) );
				if ( 'parse_str' === $name && count( $args ) > 1 ) {
					continue; // parse_str( $string, $result ): fills an array, creates no variables
				}
				list( $kind ) = $carries( isset( $args[0] ) ? $args[0] : array() );
				if ( 'input' === $kind ) {
					$uploads[]         = __( 'turns request input into variables (extract / parse_str)', 'itsmalicious' );
					$caps['varinject'] = true;
				}
			} elseif ( in_array( $name, array( 'phpinfo', 'posix_getpwuid', 'php_uname' ), true ) ) {
				$caps['recon'] = true;
			} elseif ( 'unserialize' === $name ) {
				list( $kind ) = $carries( $span( $i ) );
				if ( 'input' === $kind ) {
					$uploads[] = __( 'request input is unserialized (can start hidden code)', 'itsmalicious' );
				}
			}
		}
		// An argument list too long to read: assume the worst the file allows.
		if ( $over && isset( $caps['input'] ) && ( isset( $caps['eval'] ) || isset( $caps['exec'] ) ) ) {
			$strong[] = __( 'request input in an expression too long to follow', 'itsmalicious' );
		}
		$out['strong']  = array_values( array_unique( array_merge( $out['strong'], $strong ) ) );
		$out['direct']  = array_values( array_unique( $direct ) );
		$out['uploads'] = array_values( array_unique( $uploads ) );
		$out['caps']    = array_keys( $caps );
		return $out;
	}

	/**
	 * Does anything run when the file is loaded? $top holds the tokens outside class and function bodies.
	 * Returns 'none', 'data' or 'code'.
	 */
	private static function what_runs( array $top ) {
		$flat = '';
		foreach ( $top as $tok ) {
			$id = $tok[0];
			if ( T_CONSTANT_ENCAPSED_STRING === $id ) {
				$s = substr( $tok[1], 1, -1 );
				// A status line is not output; a redirect or printed markup is.
				$flat .= preg_match( '/^(HTTP\/\d|Status:)/i', $s ) ? 'H ' : ( ( false !== strpos( $s, '<' ) || 0 === stripos( $s, 'location:' ) || 0 === stripos( $s, 'refresh:' ) ) ? 'X ' : 'S ' );
			} elseif ( T_LNUMBER === $id || T_DNUMBER === $id ) {
				$flat .= 'N ';
			} elseif ( T_INLINE_HTML === $id ) {
				$flat .= 'HTML ';
			} elseif ( T_ENCAPSED_AND_WHITESPACE === $id || T_START_HEREDOC === $id || T_END_HEREDOC === $id ) {
				$flat .= 'Q ';
			} elseif ( T_VARIABLE === $id ) {
				$flat .= ( '$_SERVER' === $tok[1] ? 'SRV ' : 'V ' );
			} elseif ( is_int( $id ) && preg_match( '/^[\\\\a-zA-Z_\x80-\xff]/', $tok[1] ) ) {
				$w     = strtolower( ltrim( $tok[1], '\\' ) );
				$flat .= ( strlen( $w ) > 40 ? 'longname' : preg_replace( '/[^a-z0-9_:\\\\]/', '_', $w ) ) . ' ';
			} else {
				$flat .= ( is_string( $id ) ? $id : strtolower( $tok[1] ) ) . ' ';
			}
			if ( strlen( $flat ) > 200000 ) {
				return 'code'; // far too much top-level code to be a stub
			}
		}
		if ( preg_match( '/^(exit|die) (\( (S |N |- N )?\) )?;/', $flat ) ) {
			return 'none'; // nothing after an unconditional exit is ever reached
		}
		$lit    = '(?:S|N|- N|\+ N|true|false|null|__dir__|__file__|[a-z_][a-z0-9_\\\\]*+ :: [a-z_]++)';
		$data   = '(?:(?:' . $lit . '|array|=>|\.|,|\(|\)|\[|\]) )*+';
		$exists = '(?:class_exists|function_exists|interface_exists|trait_exists|enum_exists|defined) \( S (?:, (?:true|false) )?\)';
		$stop   = '(?:exit|die) (?:\( (?:S |N |- N )?\) )?; |return ; ';
		$status = '(?:header|http_response_code|status_header|nocache_headers) \( (?:(?:H|N|SRV \[ S \] \. S)(?: , (?:true|false|N))*+ )?\) ; ';
		$guards = array(
			// if ( ! defined( 'ABSPATH' ) ) { header( 'HTTP/1.1 403 Forbidden' ); exit; }  /  if ( ! class_exists( 'X' ) ) { }
			'/if \( (?:! )?' . $exists . ' (?:=== false )?(?:(?:\|\||&&) (?:! )?' . $exists . ' )*+\) (?:\{ (?:' . $status . ')*+(?:' . $stop . ')?\} |(?:' . $stop . ')|: (?:' . $stop . ')?endif ; )/',
			// defined( 'ABSPATH' ) || exit;
			'/(?:! )?' . $exists . ' (?:\|\||or|&&|and) (?:exit|die) (?:\( (?:S |N |- N )?\) )?; /',
			'/' . $status . '/',
			'/(?:' . $stop . ')/',
			// constants and literal settings
			'/const [a-z0-9_]++ = ' . $data . '; /',
			'/(?:(?:! )?' . $exists . ' (?:\|\||or|&&|and) )?define \( S , ' . $data . '; /', // the literal list also takes the closing parenthesis
			'/V = ' . $data . '; /',
			'/^; /',
		);
		$rest = $flat;
		for ( $round = 0; $round < 4; $round++ ) {
			$before = $rest;
			foreach ( $guards as $rx ) {
				$rest = preg_replace( $rx, '', $rest );
				if ( null === $rest ) {
					return 'code'; // the pattern engine gave up: never call that "nothing runs"
				}
			}
			if ( $rest === $before ) {
				break;
			}
		}
		$rest = trim( $rest );
		if ( '' === $rest ) {
			return 'none';
		}
		return 1 === preg_match( '/^return (?:\( )?' . $data . '(?:\) )?;$/', $rest ) ? 'data' : 'code';
	}

	/** A long run of base64 / hex text, or a string made mostly of \x escapes: a payload, not a sentence. */
	public static function looks_encoded( $literal ) {
		$len = strlen( $literal );
		if ( $len < 24 ) {
			return false;
		}
		$esc = preg_match_all( '/\\\\x[0-9a-fA-F]{2}|\\\\[0-7]{2,3}/', $literal );
		if ( $esc >= 8 && $esc * 4 >= $len * 0.6 && false === strpos( $literal, '-\\x' ) ) {
			return true; // mostly escapes, and not a character-class range such as [\x00-\x1F]
		}
		if ( $len < 160 ) {
			return false;
		}
		// The longest stretch without whitespace: sentences have short words, payloads do not.
		$longest = 0;
		foreach ( preg_split( '/\s+/', trim( $literal, '\'"' ) ) as $word ) {
			$longest = max( $longest, strlen( $word ) );
		}
		if ( $longest < 120 ) {
			return false;
		}
		return (bool) preg_match( '/[A-Za-z0-9+\/=]{120,}/', $literal ) || (bool) preg_match( '/[0-9a-fA-F]{200,}/', $literal );
	}

	/**
	 * Verdict for a PHP file that sits where code does not belong (the uploads folder).
	 *
	 * @return array( level, reasons ): level is 'none' (declares classes / functions / data only, nothing to report),
	 *               'low' (declarations that can write files or reach the network), 'medium' (runs harmless-looking
	 *               code when requested), 'high' (has what a backdoor needs) or 'critical' (backdoor behaviour).
	 */
	public static function verdict_for_uploads( $code ) {
		if ( ! is_string( $code ) ) {
			return array( 'high', array( __( 'the file could not be read, so its code was not checked', 'itsmalicious' ) ) );
		}
		$a = self::analyze( $code );
		if ( ! $a['known'] ) {
			return array( 'high', array( function_exists( 'token_get_all' ) ? __( 'the file is too complex to analyse', 'itsmalicious' ) : __( 'the code could not be analysed on this server (PHP tokenizer missing)', 'itsmalicious' ) ) );
		}
		if ( $a['strong'] ) {
			return array( 'critical', $a['strong'] );
		}
		$caps = array_flip( $a['caps'] );
		$runs = 'code' === $a['runs'];
		$why  = $a['uploads'];
		if ( isset( $caps['eval'] ) ) {
			$why[] = __( 'executes text as PHP code (eval)', 'itsmalicious' );
		}
		if ( isset( $caps['exec'] ) ) {
			$why[] = __( 'can run server commands', 'itsmalicious' );
		}
		if ( isset( $caps['upload'] ) ) {
			$why[] = __( 'accepts file uploads', 'itsmalicious' );
		}
		// The rest only says something about a file that actually runs when it is requested.
		if ( $runs ) {
			if ( isset( $caps['payload'] ) ) {
				$why[] = __( 'carries a long encoded payload', 'itsmalicious' );
			}
			if ( isset( $caps['layered'] ) ) {
				$why[] = __( 'hides text behind several layers of decoding', 'itsmalicious' );
			}
			if ( isset( $caps['input'] ) && ( isset( $caps['write'] ) || isset( $caps['decode'] ) || isset( $caps['varfunc'] ) || isset( $caps['include'] ) || isset( $caps['varinject'] ) ) ) {
				$why[] = __( 'reads request input and can write files, decode text or call functions by name', 'itsmalicious' );
			}
			if ( isset( $caps['recon'] ) ) {
				$why[] = __( 'reports details of the server', 'itsmalicious' );
			}
		}
		if ( $a['truncated'] ) {
			$why[] = __( 'the file is too large to analyse completely; only its first part was checked', 'itsmalicious' );
		}
		if ( $why ) {
			return array( 'high', array_values( array_unique( $why ) ) );
		}
		if ( $runs ) {
			return array( 'medium', array( isset( $caps['input'] ) ? __( 'runs code when requested and reads request input; nothing dangerous was found in it', 'itsmalicious' ) : __( 'runs code when requested; nothing dangerous was found in it', 'itsmalicious' ) ) );
		}
		if ( array_intersect( array( 'write', 'net', 'decode', 'input', 'include', 'varfunc' ), $a['caps'] ) ) {
			return array( 'low', array( __( 'only declares classes or functions (nothing runs when it is requested); they can read request input, write files or reach other servers when another file uses them', 'itsmalicious' ) ) );
		}
		return array( 'none', array() );
	}
}
