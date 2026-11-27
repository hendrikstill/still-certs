# Implement our own certificate authority

still-certs implements its own CA (root + issuing intermediate, signing, revocation) instead of orchestrating an existing engine such as step-ca, Vault/OpenBao PKI or EJBCA. This was a deliberate owner decision, and the tool is still meant for production. We therefore accept the obligations that come with it: an offline root key, the issuing key behind a pluggable signer (software first, HSM later), published revocation information, and a security review before production use.
