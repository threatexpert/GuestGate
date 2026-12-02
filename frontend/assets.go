package frontend

import "embed"

//go:embed index.html style.css files.css messages-en.js i18n.js proxy-address.js session-controls.js port-mappings.js files.js app.js global-settings.js activity.js exit-confirmation.js guestgate.ico
var Assets embed.FS
