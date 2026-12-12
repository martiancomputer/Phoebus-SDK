"""Emit station authorization transitions for the router event journal."""
from pathlib import Path
import sys

source = Path(sys.argv[1]) / 'src/ap/sta_info.c'
text = source.read_text()
hook = '''	syslog(LOG_INFO, "router-event %s " MACSTR,
	       authorized ? "authorized" : "deauthorized", MAC2STR(sta->addr));
'''
anchor = '\tif (hapd->sta_authorized_cb)\n'
if hook not in text:
    if text.count(anchor) != 1:
        raise SystemExit("Review hostapd station authorization hook")
    source.write_text('#include <syslog.h>\n' + text.replace(anchor, hook + anchor))
