# a demo issuer runs on localhost:8089 (orks serve-demo); it mints a key, and the key leaks into code
curl -s -X POST localhost:8089/demo/keys | jq -r '"API_KEY = \"" + .key + "\""' > settings.py
orks scan .
# anyone who finds it can ask the issuer to shut it off: no account, no email thread
K=$(grep -o 'orks-[A-Za-z0-9_]*' settings.py); curl -s localhost:8089/orks/revoke -d "{\"key\": \"$K\"}" | jq
K=$(grep -o 'orks-[A-Za-z0-9_]*' settings.py); curl -s localhost:8089/orks/introspect -d "{\"key\": \"$K\"}" | jq
