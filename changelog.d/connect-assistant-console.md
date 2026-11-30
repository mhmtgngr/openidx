### Added
- **"Where do you want to go?" on My Apps & Network.** A search box at the top
  of the page finds servers, applications, links and folders on the signed-in
  person's own map (`GET /my/destinations`) and shows each with its folder and
  status. "Why?" walks the diagnosis ladder for a place, or for every place of a
  folder with the device checked once (`POST /my/diagnose/target`), and words
  each rung (passes, fails, not checked yet, not known, worth fixing but not in
  the way). "Connect" and "Request access" ask for a card (`POST
  /my/assist/cards`) and press it through the normal endpoint with the card in
  `X-Assist-Intent`; where no card is shown (`ASSIST_CONNECT` observe or off) a
  privileged entry still opens with a plain click. Works without a model.
