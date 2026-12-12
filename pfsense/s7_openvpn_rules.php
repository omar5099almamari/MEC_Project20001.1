<?php
/* Codeline IDS lab - Stage 7: OpenVPN tunnel rules (guide section 8).
   VPN users reach the DMZ web servers and the staff portal only; never the database. */
require_once("globals.inc");
require_once("config.inc");
require_once("util.inc");
require_once("filter.inc");
global $config;
foreach ($config['filter']['rule'] as $x) {
	if (isset($x['descr']) && strpos($x['descr'], 'S7 ') === 0) { echo "S7 rules already exist - nothing changed\n"; exit; }
}
$GLOBALS['trk'] = time() * 10 + 500;
function r($act, $proto, $dst, $port, $descr, $log = false) {
	$GLOBALS['trk']++;
	$rule = array('type' => $act, 'interface' => 'openvpn', 'ipprotocol' => 'inet',
	              'tracker' => (string)$GLOBALS['trk'], 'descr' => 'S7 ' . $descr);
	if ($proto != 'any') { $rule['protocol'] = $proto; }
	if ($proto == 'icmp') { $rule['icmptype'] = 'echoreq'; }
	$rule['source'] = array('address' => '10.10.50.0/24');
	$d = ($dst == 'any') ? array('any' => '') : array('address' => $dst);
	if ($port != '') { $d['port'] = $port; }
	$rule['destination'] = $d;
	if ($log) { $rule['log'] = ''; }
	return $rule;
}
$new = array(
 r('pass',  'tcp',  '172.16.10.0/24', 'WEB_PORTS', 'VPN: staff to DMZ web servers', true),
 r('pass',  'tcp',  'INT_WEB', '8080', 'VPN: staff to internal portal 8080', true),
 r('pass',  'icmp', '172.16.10.0/24', '', 'VPN: ping DMZ (testing)'),
 r('block', 'any',  '10.10.15.0/24', '', 'VPN: never the database (logged)', true),
 r('block', 'any',  'any', '', 'VPN: default deny (logged)', true),
);
foreach ($new as $n) { $config['filter']['rule'][] = $n; }
write_config("Codeline S7: OpenVPN rules");
filter_configure();
echo "S7 done - " . count($new) . " OpenVPN rules added\n";
