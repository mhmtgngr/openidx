// The app's words for the server's diagnosis: a name per ladder stage and a
// title and an action per cause code. They are the tray's English words
// (agent/internal/tray/assist_causes.go), which are the console's
// (diagnose.cause.* and diagnose.stage.*) except where the page says "below".
// TestEveryCauseHasWordsInTheApp (internal/diagnose) fails when the server
// learns a cause this file has no words for.

/// A cause in words: what is wrong, and what to do about it.
class CauseWords {
  const CauseWords(this.title, this.action);
  final String title;
  final String action;
}

const stageWords = <String, String>{
  'network': 'Network',
  'agent': 'Agent',
  'tunnel': 'Tunnel',
  'device_trust': 'Device trust',
  'person': 'You',
  'entitlement': 'Access',
  'service': 'The server',
};

const causeWords = <String, CauseWords>{
  'DEVICE_REVOKED': CauseWords(
      'An administrator has removed this device\'s access.',
      'Contact IT to have the device reinstated.'),
  'DEVICE_SUSPENDED': CauseWords(
      'This device is suspended because it did not meet the security requirements in time.',
      'Fix the items listed for this device under My Devices in the OpenIDX portal, then ask IT to reinstate it.'),
  'DEVICE_PENDING': CauseWords(
      'This device is waiting for an administrator to approve it.',
      'Nothing to do on your side; ask IT to approve the device if it is urgent.'),
  'NO_DEVICE': CauseWords(
      'You have no device registered with OpenIDX.',
      'Choose "Add a device" and follow the steps on the computer you want to connect.'),
  'NOT_ENROLLED': CauseWords(
      'The agent on this device is not registered yet.',
      'Choose "Add a device" and follow the steps on that device.'),
  'AUTH_INVALID': CauseWords(
      'The server no longer accepts this device\'s sign-in.',
      'Register the device again with "Add a device".'),
  'SERVICE_NOT_RUNNING': CauseWords(
      'The OpenIDX agent is not running on the device.',
      'Restart the computer, or ask IT to start the OpenIDX Agent service.'),
  'DEVICE_OFFLINE': CauseWords(
      'The device has not been in touch with OpenIDX recently.',
      'Turn the device on, check that it is online and that the OpenIDX agent is running, then check again.'),
  'NO_NETWORK': CauseWords(
      'The device is not connected to any network.',
      'Turn on Wi-Fi or plug in the network cable, then check again.'),
  'CAPTIVE_PORTAL': CauseWords(
      'The network wants you to sign in on a web page first, as hotel and guest Wi-Fi do.',
      'Open a browser, sign in on the page it shows, then check again.'),
  'NO_INTERNET': CauseWords(
      'The device is on a network, but that network does not reach the internet.',
      'Try another network (a phone hotspot, for example) or restart the modem. If others on the same network have the same problem, tell whoever runs it.'),
  'CLOCK_SKEW': CauseWords(
      'The device\'s clock is wrong by more than five minutes.',
      'Turn on automatic date and time in the system settings.'),
  'DNS_FAIL': CauseWords(
      'The device cannot find the OpenIDX server on its network.',
      'Check that the device is online; if other sites work, try another network and tell IT.'),
  'TLS_INTERCEPTED': CauseWords(
      'The network is intercepting the secure connection, or wants you to sign in first.',
      'Open a browser on the device and complete any Wi-Fi sign-in page. On a company network, ask IT about TLS inspection.'),
  'PROXY_BLOCK': CauseWords(
      'The network\'s proxy asks for a user name and password.',
      'Ask IT for the proxy settings the OpenIDX agent should use.'),
  'NETWORK_BLOCKED': CauseWords(
      'The device\'s network does not let it reach OpenIDX.',
      'Try another network, for example a phone hotspot. If that works, tell IT which network blocked it.'),
  'SERVER_ERROR': CauseWords(
      'OpenIDX itself is reporting an error.',
      'Nothing is wrong with your device. Wait a few minutes and try again.'),
  'DNS_INTERCEPTED': CauseWords(
      'Other software on the device (usually a VPN client) answers DNS questions meant for the secure tunnel.',
      'Applications opened by address still work. For names, ask IT to exempt the tunnel\'s DNS range (100.64.0.0/10) in the VPN client\'s DNS enforcement.'),
  'IDENTITY_EXPIRED': CauseWords(
      'The device\'s network identity is missing or has expired.',
      'Register the device again with "Add a device".'),
  'TUNNEL_NOT_INSTALLED': CauseWords(
      'The secure tunnel component is not installed on the device.',
      'Reinstall the OpenIDX agent, or ask IT for the full installer.'),
  'TUNNEL_DOWN': CauseWords(
      'The secure tunnel on the device is not working.',
      'Restart the computer. If it still fails, tell IT and mention this message.'),
  'AGENT_OUTDATED': CauseWords(
      'The OpenIDX agent on the device is out of date.',
      'Leave the device on and online; it updates itself. Tell IT if this stays for more than a day.'),
  'POSTURE_FAIL': CauseWords(
      'The device does not meet the security requirements.',
      'Fix the items listed for this device under My Devices in the OpenIDX portal; access returns once they pass.'),
  'NOT_ASSIGNED': CauseWords(
      'You have not been given access to this application.',
      'Request access, or ask your manager or IT.'),
  'STEPUP_REQUIRED': CauseWords(
      'This application asks you to confirm your identity again.',
      'Sign in again and complete the extra verification step.'),
  'APPROVAL_REQUIRED': CauseWords(
      'This connection needs approval before each session.',
      'Ask for access; the session can start once an approver says yes.'),
  'MODERATOR_REQUIRED': CauseWords(
      'A moderator has to join this session.',
      'Start the session and wait; it opens when a moderator joins.'),
  'SERVICE_NO_TERMINATOR': CauseWords(
      'The application is not reachable from the OpenIDX network right now.',
      'Nothing is wrong on your side. Tell IT which application does not open.'),
  'POLICY_GAP': CauseWords(
      'The network rules do not yet let your device reach this application.',
      'Nothing is wrong on your side. Tell IT which application does not open.'),
  'TARGET_PORT_CLOSED': CauseWords(
      'The server is not accepting this kind of connection right now.',
      'Tell IT: the remote access service on that server is off or blocked by its own firewall.'),
  'CREDENTIAL_MISSING': CauseWords(
      'No sign-in details are set up for this connection.',
      'Tell IT; they add the account this connection signs in with.'),
  'UNKNOWN': CauseWords(
      'We could not tell what is wrong from here.',
      'On the device, open the OpenIDX tray icon and choose "Why can\'t I connect?", then give IT the support code it shows.'),
};
