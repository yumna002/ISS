import base64
import pickle
import ast

import cryptography
from Asymmetric import Asymmetric
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding



class DigitalSignature:
    def __init__(self):
        self.client_private_key=None
        self.client_public_key=None

    def set_client_private_key(self,client_private_key):
        # Load the private key from PEM-encoded bytes
        new_client_private_key = cryptography.hazmat.primitives.serialization.load_pem_private_key(
        client_private_key, password=None,  # Set password if applicable
        backend=default_backend()
        )
        self.client_private_key=new_client_private_key

    def set_client_public_key(self,client_public_key):
        # Load the private key from PEM-encoded bytes
        new_client_public_key = serialization.load_pem_public_key(
            client_public_key,
            backend=default_backend()
        )
        self.client_public_key=new_client_public_key

    def sign_data(self,data):
        #sign data using private cleint key
        signature = self.client_private_key.sign(
            #pickle.dumps(data),
            data.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return signature

    def verify_signature(self,data,signature):
        try:
            self.client_public_key.verify(
                signature,
                #data,
                data.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return 1
        except Exception:
            return 0

