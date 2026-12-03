<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Request-inspection rules used by the firewall. Each rule is a regex tested against
 * decoded request parameters (query, body, cookies, selected headers).
 */
class ITSM_WAF_Rules {

	public static function rules() {
		return array(
			'sqli'    => array(
				'label'    => __( 'SQL Injection', 'itsmalicious' ),
				'patterns' => array(
					'/(\bunion\b(?:\s|\/\*.*?\*\/)+(all(?:\s|\/\*.*?\*\/)+)?\bselect\b)/i',
					'/(\bselect\b[\s\/\*]+.{0,100}\bfrom\b[\s\/\*]+(information_schema|mysql\.|wp_users|wp_options))/i',
					'/(?:\b(?:and|or|select|where|union|having|then|else|when|if)\b|[=;,\'"(|&])\s*\(*\s*\b(sleep|benchmark|pg_sleep)\s*\(\s*[\d\'"]/i',
					'/\bwaitfor\s+delay\s+[\'"]/i',
					'/(?:[\'")]\s*|^\s*)(?:or|and)[\s\/\*]+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/i',
					'/(\bextractvalue\s*\(|\bupdatexml\s*\(|\bload_file\s*\(|\binto\s+(out|dump)file\b)/i',
					'/(;\s*(drop|alter|truncate|insert|update|delete)\s+(table|into|from)\b)/i',
					'/(\/\*!\d{5}|@@version|\bconcat_ws\s*\(|\bgroup_concat\s*\()/i',
				),
			),
			'xss'     => array(
				'label'    => __( 'Cross-Site Scripting', 'itsmalicious' ),
				'patterns' => array(
					'/<\s*script\b[^>]*>/i',
					'/\bon(load|error|mouseover|focus|click|animationstart|toggle|pointerenter)\s*=/i',
					'/javascript\s*:\s*[a-z]/i',
					'/<\s*(iframe|object|embed|svg|math)\b[^>]*(src|onload|href)\s*=/i',
					'/\bdocument\.(cookie|location|write)\b/i',
					'/(\beval|\bsetTimeout|\bsetInterval|\bFunction)\s*\(\s*(atob|unescape|String\.fromCharCode)/i',
				),
			),
			'lfi'     => array(
				'label'    => __( 'File Inclusion / Traversal', 'itsmalicious' ),
				'patterns' => array(
					'/(\.\.[\/\\\\]){2,}/',
					'/(%2e%2e(%2f|%5c)){2,}/i',
					'/\/(etc\/(passwd|shadow|hosts|group)|proc\/self\/environ|windows\/win\.ini|boot\.ini)\b/i',
					'/(php|data|expect|phar|zip|glob|file):\/\/.{0,10}(input|filter|base64|text\/plain)/i',
					'/\bwp-config\.php(\.|~|bak|old|save|swp)/i',
				),
			),
			'rce'     => array(
				'label'    => __( 'Remote Code Execution', 'itsmalicious' ),
				'patterns' => array(
					'/\b(system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)\s*\(\s*(?:[\'"$`]|base64_decode|gzinflate|gzuncompress|str_rot13|chr\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)|[a-z_]+\s*\()/i',
					'/\b(eval|assert|create_function)\s*\(\s*(base64_decode|gzinflate|str_rot13|\$_(GET|POST|REQUEST|COOKIE))/i',
					'/\$\{\s*(jndi|\$\{)/i', // log4shell style
					'/\b(wget|curl)\s+(-\w+\s+)*https?:\/\/[^\s]+\s*(\||;|&&)\s*(sh|bash|perl|python)/i',
					'/\bcall_user_func(_array)?\s*\(\s*[\'"](system|exec|passthru|shell_exec)/i',
					'/O:\d+:"[A-Za-z_\\\\]+":\d+:\{/', // PHP object injection
					'/\b(preg_replace)\s*\(\s*[\'"].*\/[a-z]*e[a-z]*[\'"]/i',
				),
			),
			'upload'  => array(
				'label'    => __( 'Malicious Upload', 'itsmalicious' ),
				'patterns' => array(), // handled in files inspection
			),
			'scanner' => array(
				'label'    => __( 'Vulnerability Scanner', 'itsmalicious' ),
				'patterns' => array(
					'/\b(sqlmap|nikto|acunetix|nessus|openvas|w3af|havij|zgrab|masscan|nmap|dirbuster|gobuster|wpscan)\b/i',
				),
			),
		);
	}

	/** Extensions a web server may execute as code; checked anywhere inside a file name. */
	public static function executable_extensions() {
		return array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'phps', 'shtml' ); // what a web server may run through multi-extension handling; "pl", "py" and the like are ordinary words and country codes in file names
	}

	/** Dangerous file extensions for uploads (checked as the final extension). */
	public static function dangerous_extensions() {
		return array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'phps', 'shtml', 'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'htaccess', 'htpasswd', 'ini', 'exe', 'dll', 'bat', 'cmd', 'com', 'js' );
	}
}
