# Demo PKI for 3S+: a root CA and certificates (ECDSA P-256) for the AS, the Stream Server and the user alice.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\gen-pki.ps1
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force pki | Out-Null
$pw = "changeit"        # demo keystore password (a real deployment asks for it / uses one per keystore)

# 1. root CA (self-signed, BasicConstraints CA=true)
keytool -genkeypair -alias ca -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA -dname "CN=3S Root CA" `
        -ext bc:c -validity 365 -keystore pki/ca.p12 -storetype PKCS12 -storepass $pw
keytool -exportcert -rfc -alias ca -keystore pki/ca.p12 -storepass $pw -file pki/ca.crt

# 2. one key pair + certificate signed by the CA for each entity
$entities = @( @("as", "CN=3S-AS"), @("streamserver", "CN=3S-StreamServer"), @("alice", "CN=alice@nova.pt") )
foreach ($e in $entities) {
    $name = $e[0]; $dn = $e[1]
    keytool -genkeypair -alias $name -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA -dname $dn `
            -validity 365 -keystore pki/$name.p12 -storetype PKCS12 -storepass $pw
    keytool -certreq -alias $name -keystore pki/$name.p12 -storepass $pw -file pki/$name.csr
    keytool -gencert -alias ca -keystore pki/ca.p12 -storepass $pw -infile pki/$name.csr -outfile pki/$name.crt `
            -rfc -validity 365 -sigalg SHA256withECDSA -ext ku:c=digitalSignature
    keytool -importcert -alias ca -file pki/ca.crt -keystore pki/$name.p12 -storepass $pw -noprompt
    keytool -importcert -alias $name -file pki/$name.crt -keystore pki/$name.p12 -storepass $pw
    Remove-Item pki/$name.csr
}

# 3. for the tests only: an impostor "3S-AS" with a SELF-SIGNED certificate (not issued by our CA)
keytool -genkeypair -alias rogue -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA -dname "CN=3S-AS" `
        -validity 365 -keystore pki/rogue-as.p12 -storetype PKCS12 -storepass $pw
Write-Host "PKI created in ./pki"