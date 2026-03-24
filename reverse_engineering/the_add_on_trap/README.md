# The Add-On Trap Write-up

## Summary
The `.xpi` file is a Firefox extension. The background script exfiltrates URLs to a webhook that is stored as a Fernet-encrypted token. The Fernet key is embedded in the background script as a base64 string. Decrypting the token yields the flag.

## Files Inspected
- `56102ec0438646c68605-1.0.xpi` (extension archive)
- `manifest.json`
- `popup.html`, `assets/script.js` (UI and IP geolocation logic)
- `background/main.js` (exfiltration + encrypted webhook)

## Key Findings
### 1) Exfiltration logic
`background/main.js` registers a listener on page navigation:
- `browser.webNavigation.onCompleted.addListener(logOnCompleted)`
- It builds a payload with the visited `details.url`
- It posts the payload to an encrypted `webhookUrl`

### 2) Embedded Fernet key
The script contains a hard-coded key:
```
const key = "cGljb0NURnt5b3UncmUgb24gdGhlIHJpZ2h0IHRyYX0="
```
This is a url-safe base64 string that decodes to 32 bytes, which is valid for Fernet.

### 3) Encrypted token
The webhook is stored as a Fernet token:
```
const webhookUrl = "gAAAAABmfRjwFKUB-X3GBBqaN1tZYcPg5oLJVJ5XQHFogEgcRSxSis1e4qwicAKohmjqaD-QG8DIN5ie3uijCVAe3xiYmoEHlxATWUP3DC97R00Cgkw4f3HZKsP5xHewOqVPH8ap9FbE"
```

## Decryption
Using the Fernet key above to decrypt the token yields the flag.

### Python one-liner
```python
from cryptography.fernet import Fernet
key=b"cGljb0NURnt5b3UncmUgb24gdGhlIHJpZ2h0IHRyYX0="
token=b"gAAAAABmfRjwFKUB-X3GBBqaN1tZYcPg5oLJVJ5XQHFogEgcRSxSis1e4qwicAKohmjqaD-QG8DIN5ie3uijCVAe3xiYmoEHlxATWUP3DC97R00Cgkw4f3HZKsP5xHewOqVPH8ap9FbE"
print(Fernet(key).decrypt(token).decode())
```

## Flag
```
picoCTF{Us3_4dd/0ns_v3ry_c4r3fully1}
```
