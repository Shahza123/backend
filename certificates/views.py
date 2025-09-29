
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator
from django.views.decorators.clickjacking import xframe_options_exempt
import subprocess
import tempfile
import logging
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import DNSName, SubjectAlternativeName
import requests

# Step-CA server and provisioner configuration
STEP_CA_URL = "https://192.168.18.249:9000"
PROVISIONER_NAME = "admin"
PROVISIONER_JWK_PATH = "/home/ca/.step/provisioners/admin.jwk"  # Adjust path
PROVISIONER_PASSWORD = "admin123"  # Password to unlock JWK

@csrf_exempt
@api_view(['POST'])
def issue_certificate(request):
    """
    Generate private key + CSR, generate OTT, request Step-CA to sign certificate.
    """
    data = request.data
    common_name = data.get("common_name")
    sans = data.get("sans")  # Optional list of SANs

    if not common_name:
        return Response({"error": "common_name is required"}, status=status.HTTP_400_BAD_REQUEST)

    # 1️⃣ Generate RSA private key
    try:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ).decode()
    except Exception as e:
        logging.exception("Private key generation failed")
        return Response({"error": "Failed to generate private key", "details": str(e)}, status=500)

    # 2️⃣ Generate CSR
    try:
        name_attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
        csr_builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(name_attrs))
        if sans:
            csr_builder = csr_builder.add_extension(
                SubjectAlternativeName([DNSName(san) for san in sans]),
                critical=False
            )
        csr = csr_builder.sign(private_key, hashes.SHA256())
        csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    except Exception as e:
        logging.exception("CSR generation failed")
        return Response({"error": "Failed to generate CSR", "details": str(e)}, status=500)

    # 3️⃣ Generate short-lived OTT using step CLI
    try:
        result = subprocess.run(
            [
                "step", "ca", "token",
                common_name,
                "--provisioner", PROVISIONER_NAME,
                "--ca-url", STEP_CA_URL,
                "--root", "/home/ca/.step/certs/root_ca.crt"
            ],
            input=PROVISIONER_PASSWORD + "\n",
            capture_output=True,
            text=True,
            check=True
        )
        ott = result.stdout.strip()
    except subprocess.CalledProcessError as e:
        logging.exception("Failed to generate OTT")
        return Response({"error": "Failed to generate OTT", "details": e.stderr}, status=500)

    # 4️⃣ Request Step-CA to sign the CSR
    try:
        headers = {"Authorization": f"Bearer {ott}"}
        payload = {"csr": csr_pem}
        resp = requests.post(f"{STEP_CA_URL}/1.0/sign", json=payload, headers=headers, verify=False)
        if resp.status_code != 200:
            return Response({"error": "Step-CA signing failed", "details": resp.text}, status=resp.status_code)
        cert_pem = resp.json().get("crt") or resp.json().get("certificate")
    except Exception as e:
        logging.exception("Step-CA signing request failed")
        return Response({"error": "Step-CA request failed", "details": str(e)}, status=502)

    # 5️⃣ Return certificate and private key
    response = Response({
        "certificate": cert_pem,
        "private_key": private_key_pem
    }, status=200)
    response["Access-Control-Allow-Origin"] = "*"
    response["Access-Control-Allow-Methods"] = "POST, OPTIONS"
    response["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@csrf_exempt
@api_view(['DELETE'])
def delete_certificate(request):
    """
    Placeholder endpoint to delete a certificate
    Expects JSON body: cert_id
    """
    cert_id = request.data.get('cert_id')
    if not cert_id:
        response = Response({"error": "cert_id is required"}, status=400)
        response["Access-Control-Allow-Origin"] = "*"
        response["Access-Control-Allow-Methods"] = "DELETE, OPTIONS"
        response["Access-Control-Allow-Headers"] = "Content-Type"
        return response
    response = Response({"message": f"Certificate {cert_id} deleted successfully."}, status=200)
    response["Access-Control-Allow-Origin"] = "*"
    response["Access-Control-Allow-Methods"] = "DELETE, OPTIONS"
    response["Access-Control-Allow-Headers"] = "Content-Type"
    return response
