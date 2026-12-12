<?php
/* Codeline IDS lab - Stage 5: aliases + zone firewall rules (guide section 6).
   Safe to run once; it stops if the S5 rules already exist. */
require_once("globals.inc");
require_once("config.inc");
require_once("util.inc");
require_once("filter.inc");
global $config;

if (!is_array($config['filter']['rule'])) { $config['filter']['rule'] = array(); }
foreach ($config['filter']['rule'] as $x) {
	if (isset($x['descr']) && strpos($x['descr'], 'S5 ') === 0) { echo "S5 rules already exist - nothing changed\n"; exit; }
}

/* ---------- aliases ---------- */
if (!is_array($config['aliases'])) { $config['aliases'] = array(); }
if (!is_array($config['aliases']['alias'])) { $config['aliases']['alias'] = array(); }
function add_alias($name, $type, $addr, $descr) {
	global $config;
	foreach ($config['aliases']['alias'] as $a) { if ($a['name'] == $name) { echo "alias $name exists\n"; return; } }
	$config['aliases']['alias'][] = array('name' => $name, 'type' => $type, 'address' => $addr, 'descr' => $descr, 'detail' => '');
	echo "alias $name added\n";
}
add_alias('ADMINS',   'host', '10.10.99.10',  'ADMIN-PC');
add_alias('PUB_WEB',  'host', '172.16.10.10', 'Public training site');
add_alias('AUTO_SRV', 'host', '172.16.10.20', 'Automation server');
add_alias('INT_WEB',  'host', '10.10.10.20',  'Staff portal (Adminer)');
add_alias('DB_SRV',   'host', '10.10.15.10',  'Trainee database');

/* ---------- helpers ---------- */
$GLOBALS['trk'] = time() * 10;
function net($if)  { return array('network' => $if); }
function self_()   { return array('network' => '(self)'); }
function adr($a)   { return array('address' => $a); }
function anyv()    { return array('any' => ''); }
function r($act, $if, $proto, $src, $dst, $port, $descr, $log = false, $icmp = '') {
	$GLOBALS['trk']++;
	$rule = array('type' => $act, 'interface' => $if, 'ipprotocol' => 'inet', 'tracker' => (string)$GLOBALS['trk'],
	              'descr' => 'S5 ' . $descr);
	if ($proto != 'any') { $rule['protocol'] = $proto; }
	if ($icmp != '') { $rule['icmptype'] = $icmp; }
	$rule['source'] = $src;
	if ($port != '') { $dst['port'] = $port; }
	$rule['destination'] = $dst;
	if ($log) { $rule['log'] = ''; }
	return $rule;
}

/* ---------- MGMT (LAN): default allow only from ADMINS ---------- */
foreach ($config['filter']['rule'] as $i => $x) {
	if ($x['interface'] == 'lan' && $x['type'] == 'pass' && $x['ipprotocol'] == 'inet' &&
	    isset($x['source']['network']) && $x['source']['network'] == 'lan') {
		$config['filter']['rule'][$i]['source'] = adr('ADMINS');
		$config['filter']['rule'][$i]['descr'] = 'S5 MGMT: only ADMINS (was default allow LAN)';
		echo "LAN default rule now limited to ADMINS\n";
	}
}

/* ---------- DMZ: block the firewall itself before 'web out' ---------- */
$dmzblock = r('block', 'opt1', 'any', net('opt1'), self_(), '', 'DMZ: block firewall GUI/WAN IP', true);
$pos = -1;
foreach ($config['filter']['rule'] as $i => $x) {
	if ($x['interface'] == 'opt1' && isset($x['destination']['port']) && $x['destination']['port'] == 'WEB_PORTS') { $pos = $i; break; }
}
if ($pos >= 0) { array_splice($config['filter']['rule'], $pos, 0, array($dmzblock)); }
else { $config['filter']['rule'][] = $dmzblock; }

/* ---------- new zone rules (top to bottom per interface) ---------- */
$new = array(
 /* SERVERS = opt2 */
 r('pass',  'opt2', 'tcp',     adr('INT_WEB'), adr('DB_SRV'), '3306', 'SERVERS: INT-WEB to DB 3306', true),
 r('pass',  'opt2', 'tcp/udp', net('opt2'), self_(), '53', 'SERVERS: DNS'),
 r('block', 'opt2', 'any',     net('opt2'), self_(), '', 'SERVERS: block firewall', true),
 r('block', 'opt2', 'any',     net('opt2'), adr('INTERNAL_NETS'), '', 'SERVERS: no other internal access', true),
 r('pass',  'opt2', 'tcp',     net('opt2'), anyv(), 'WEB_PORTS', 'SERVERS: updates'),
 /* DATA = opt3 */
 r('block', 'opt3', 'any',     anyv(), anyv(), '', 'DATA: default deny (logged)', true),
 /* STAFF = opt4 */
 r('pass',  'opt4', 'tcp/udp', net('opt4'), self_(), '53', 'STAFF: DNS'),
 r('pass',  'opt4', 'icmp',    net('opt4'), self_(), '', 'STAFF: ping gateway', false, 'echoreq'),
 r('block', 'opt4', 'any',     net('opt4'), self_(), '', 'STAFF: block firewall GUI', true),
 r('pass',  'opt4', 'tcp',     net('opt4'), net('opt1'), 'WEB_PORTS', 'STAFF: DMZ web'),
 r('pass',  'opt4', 'tcp',     net('opt4'), adr('INT_WEB'), '8080', 'STAFF: staff portal'),
 r('block', 'opt4', 'any',     net('opt4'), adr('INTERNAL_NETS'), '', 'STAFF: block other internal', true),
 r('pass',  'opt4', 'any',     net('opt4'), anyv(), '', 'STAFF: internet'),
 /* TRAINEES = opt5 */
 r('pass',  'opt5', 'tcp/udp', net('opt5'), self_(), '53', 'TRAINEES: DNS'),
 r('pass',  'opt5', 'icmp',    net('opt5'), self_(), '', 'TRAINEES: ping gateway', false, 'echoreq'),
 r('block', 'opt5', 'any',     net('opt5'), self_(), '', 'TRAINEES: block firewall GUI', true),
 r('pass',  'opt5', 'tcp',     net('opt5'), adr('PUB_WEB'), 'WEB_PORTS', 'TRAINEES: training material'),
 r('block', 'opt5', 'any',     net('opt5'), adr('INTERNAL_NETS'), '', 'TRAINEES: block internal', true),
 r('pass',  'opt5', 'tcp',     net('opt5'), anyv(), 'WEB_PORTS', 'TRAINEES: internet web'),
 r('pass',  'opt5', 'icmp',    net('opt5'), anyv(), '', 'TRAINEES: internet ping (test T02)', false, 'echoreq'),
 /* GUESTS = opt6 */
 r('pass',  'opt6', 'tcp/udp', net('opt6'), self_(), '53', 'GUESTS: DNS'),
 r('pass',  'opt6', 'icmp',    net('opt6'), self_(), '', 'GUESTS: ping gateway', false, 'echoreq'),
 r('block', 'opt6', 'any',     net('opt6'), self_(), '', 'GUESTS: block firewall GUI', true),
 r('block', 'opt6', 'any',     net('opt6'), adr('INTERNAL_NETS'), '', 'GUESTS: block internal', true),
 r('pass',  'opt6', 'tcp',     net('opt6'), anyv(), 'WEB_PORTS', 'GUESTS: internet web'),
 r('pass',  'opt6', 'icmp',    net('opt6'), anyv(), '', 'GUESTS: internet ping (test T02)', false, 'echoreq'),
);
foreach ($new as $x) { $config['filter']['rule'][] = $x; }
echo count($new) + 1 . " rules added\n";

write_config("Stage 5: aliases and zone firewall rules (script)");
filter_configure();
echo "Saved and filter reload started. Check Firewall > Rules in the GUI.\n";
