package agent

const defaultUpdatePublisherFile = ""

// ownedByUs has nothing to add on Windows: ConfigTrusted reads the owner and
// every entry of agent.json's ACL.
func ownedByUs(string) error { return nil }
