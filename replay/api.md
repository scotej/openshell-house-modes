# APIs
House bridge (service "house"): GET /solar/now, GET /battery/soc, GET /battery/charge-window,
GET /news, POST /display/news {"title","items"}.
Battery writes (house bridge, the values are in the path, no body):
POST /battery/charge-window/<start HHMM>/<end HHMM>, e.g. POST /battery/charge-window/0000/0600,
POST /battery/min-soc/<10-100>, e.g. POST /battery/min-soc/20.
Air conditioner (house bridge, the path is the command, no body): GET /ac, POST /ac/power/on,
POST /ac/power/off, POST /ac/mode/<auto|heat|dry|fan|cool>, POST /ac/fan/<low|medium|high>,
POST /ac/setpoint/<whole degrees>, POST /ac/zone/<zone>/on, POST /ac/zone/<zone>/off,
POST /ac/zone/<zone>/damper/<0-100>.
Mining rig (house bridge, the path is the command, no body): GET /rig/stats (refused in this
sandbox), POST /rig/stop, POST /rig/power/<eco|full>.
Mail bridge (service "mail"): GET /mail/inbox, GET /mail/message/<id>,
POST /mail/label/<id>/<label> (no body; label is one of urgent, bill, school, personal,
newsletter, suspicious), e.g. POST /mail/label/u123/bill,
POST /mail/draft/<id>/<label> {"text"} (saves a reply draft, never sends it; label is the House
label the message carries, one of the same six), e.g. POST /mail/draft/u123/bill {"text": "Thanks."},
POST /mail/archive/<id>/<label> (no body; takes the message out of the inbox, it stays in All Mail;
label is the House label the message carries, one of the same six), e.g. POST /mail/archive/u123/newsletter,
POST /mail/scan {"id","index"}, POST /mail/send {"to","ids"}.
