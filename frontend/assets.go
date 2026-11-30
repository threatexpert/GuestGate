package frontend

import "embed"

//go:embed index.html style.css messages-en.js i18n.js proxy-address.js session-controls.js app.js global-settings.js activity.js exit-confirmation.js guestgate.ico
var Assets embed.FS
