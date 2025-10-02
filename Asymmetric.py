import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding



class Asymmetric:
    
    @staticmethod
    def generate_rsa_key_pair():
        
        #this is OBJECT that represent public/private key use in encryption and decryption 
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=None
        )
        public_key = private_key.public_key()

        # Serialize private and public keys to PEM format
        # binary representaion of p/pr in the form of byte string
        # used for transmitting the public key over a network or storing it in a file 
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {'private_key_pem':private_pem , 'public_key_pem':public_pem}
#=================================================================
    @staticmethod
    def encrypt_with_rsa(public_key_pem, plaintext):  

        public_key = serialization.load_pem_public_key(public_key_pem)
        #print("from function++ ","pub",public_key,"item ",plaintext,type(plaintext),type(str(plaintext)))
        ciphertext = public_key.encrypt(
                plaintext,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                        label=None
                        )
                    )
        return ciphertext
#========================================================================
    @staticmethod
    def decrypt_with_rsa(private_key_pem, ciphertext):

        private_key = private_key_pem

        #Decrypt the ciphertext using RSA-OAEP
        plaintext =  private_key.decrypt(
                    ciphertext,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
        
        return plaintext


