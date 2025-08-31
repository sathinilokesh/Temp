import subprocess
import re
from typing import Optional, Tuple

def get_cert_sha256_and_cn(apk_path: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Extract (SHA256 fingerprint, Issuer CN) from an APK using apksigner.
    Requires Android SDK's apksigner in PATH.
    """
    try:
        result = subprocess.run(
            ["apksigner.bat", "verify", "--print-certs", apk_path],
            capture_output=True,
            text=True,
            check=True
        )
        output = result.stdout

        # Extract SHA-256 fingerprint
        sha256 = None
        match = re.search(r"SHA-256 digest:\s*([0-9a-fA-F:]+)", output)
        if match:
            sha256 = match.group(1).replace(":", "").lower()

        # Extract CN (Common Name)
        cn = None
        match = re.search(r"certificate DN:.*CN=([^,]+)", output)
        if match:
            cn = match.group(1).strip()

        return sha256, cn

    except subprocess.CalledProcessError as e:
        print("apksigner failed:", e.stderr)
        return None, None




# from typing import Optional, Tuple
# from androguard.core.apk import APK
# import binascii


# def get_cert_sha256_and_cn(apk: APK) -> Tuple[Optional[str], Optional[str]]:
#     """Return (SHA256 fingerprint, issuer CN) if certificate is present."""
#     try:
#         certs = apk.get_certificates()
#         if not certs:
#             return None, None

#         cert = certs[0]

#         # SHA256 fingerprint
#         sha256 = binascii.hexlify(cert.sha256_fingerprint).decode().lower()

#         # Issuer CN
#         cn = None
#         try:
#             # Newer androguard (preferred way)
#             cn = cert.issuer.native.get("common_name")
#         except Exception:
#             # Fallback to string parsing
#             issuer_str = cert.issuer.human_friendly
#             if issuer_str:
#                 for part in issuer_str.split(","):
#                     if part.strip().startswith("CN="):
#                         cn = part.strip()[3:]
#                         break

#         return sha256, cn
#     except Exception:
#         return None, None


