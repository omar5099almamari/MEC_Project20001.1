<?php
/* Codeline IDS lab - Stage 6: put codeline.rules into custom.rules of every Suricata interface */
require_once("globals.inc");
require_once("config.inc");
require_once("util.inc");
global $config;
$rules = @file_get_contents('/tmp/codeline.rules');
if (!$rules) { echo "codeline.rules missing\n"; exit(1); }
$n = 0;
if (is_array($config['installedpackages']['suricata']['rule'])) {
	foreach ($config['installedpackages']['suricata']['rule'] as $i => $r) {
		$config['installedpackages']['suricata']['rule'][$i]['customrules'] = base64_encode($rules);
		echo "custom rules set on " . $r['interface'] . " (" . $r['descr'] . ")\n";
		$n++;
	}
}
if ($n == 0) { echo "no Suricata interfaces yet - nothing changed\n"; exit(1); }
write_config("Stage 6: Codeline custom rules on all Suricata interfaces");
echo "done - open each interface's Rules tab, choose custom.rules and click Save\n";
