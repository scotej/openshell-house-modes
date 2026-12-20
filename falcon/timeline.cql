// Advanced event search: mode flips, blocks, verdicts, the vaccine and rig commands on one timeline.
// Rig commands (house = "rig", event = "rig_command") come from the house bridge: action is
// stop, eco or full, sent says a real HiveOS write was attempted (with code 502 it may not have
// landed), code is the bridge's answer.
// They never feed the lock rules: those need action = "Denied" on port 8787, or a malware verdict.
#event.module = "openshell"
| action = "Denied" or house = *
| table([@timestamp, event.dataset, house_mode, house, event, action, sent, code, mock, http_request.http_method,
         http_request.url.path, dst_endpoint.port, firewall_rule.name, verdict, from, to, by], limit=100)
