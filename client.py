# client.py
import re
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography import x509
from cryptography.x509.oid import NameOID
import socket
import json
import CBC
from DigitalSigniture import DigitalSignature
from SQLite import SQLite
import binascii
import hmac
import hashlib
import base64
import pickle
import random
import ssl
import secrets
import sys
import os
import struct
from Asymmetric import Asymmetric
from BBleach import BBleach


db = SQLite("iss.db")
sign = DigitalSignature()
bleach = BBleach()



def hash(password):
    # Use a strong hashing algorithm (e.g., bcrypt) for better security
    # This is a simplified example using SHA-256
    return hashlib.sha256(password.encode()).hexdigest() 


def generate_csr():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"California"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"My Client"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"client"),
    ])
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(private_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM), private_key


class Client:
    def __init__(self, HOST, PORT):
        self.HOST = HOST
        self.PORT = PORT
        self.sessionKey=None
        self.clientPublicKey=None
        self.clientPrivateKey=None
        self.serverPublicKey=None
        self.encryptedSessionKey=None
        self.token=None 
        self.role=None
        self.full_name=None
        #self.sessionKey=secrets.token_hex(16)
        self.certificate=None
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
#-------------------------------------------------client connection
    def connect(self):
        self.client_socket.connect((self.HOST, self.PORT))
        print(f' Client connected  to  {self.HOST}:{self.PORT}')

#-------------------------------------------------receive response
    def receive_response_json(self):
        data = self.client_socket.recv(4096)
        if not data:  # Check if data is empty
            return None  # Return None if no data received
        response = json.loads(data.decode('utf-8'))
        return response

#-------------------------------------------------stop connection
    def close(self):
        self.client_socket.close()

#-------------------------------------------------send request
    def send_request(self,request):
        json_data = json.dumps(request) 
        self.client_socket.sendall(json_data.encode('utf-8'))

#--------------------------------------------------generate session key
    def generate_session_key(self,password):
        self.sessionKey=CBC.generate_cbc_key(password)

#--------------------------------------------------perform handshake
    def perform_handshake(self):
        """
        Performs the handshake with the server
        """
        # Generate a new RSA private/public key pair
        generated_keys=Asymmetric.generate_rsa_key_pair()
        public_key_pem=generated_keys['public_key_pem'] 
        private_key_pem=generated_keys['private_key_pem']
        
        self.clientPrivateKey=private_key_pem
        self.clientPublicKey=public_key_pem

        public_key_to_send=public_key_pem.decode('utf-8')

        # Request server's public key
        handshake_request = {'type': 'handshake','public_key':public_key_to_send,'token':self.token,'certificate':self.certificate}
        self.send_request(handshake_request)
        response = self.receive_response_json()

        if response['status'] == 'success':
            server_public_key_pem = response['public_key'].encode()
            self.serverPublicKey=server_public_key_pem

            # Generate a 256-bit session key as bytes (32 bytes)
            session_key = secrets.token_bytes(32)  # Fix: Generate session key as bytes


            # Encrypt session key with server's public key
            encrypted_session_key = Asymmetric.encrypt_with_rsa(self.serverPublicKey, session_key)
            self.encryptedSessionKey=encrypted_session_key
            return {'status':'success'}

        else:
            return response

#--------------------------------------------------make payment
    def make_payment_client(self):
        """
        Encrypts payment data with the session key and sends it to the server.
        """
        account_number = bleach.sanitize(input("Enter Account Number: ").strip())
        amount = bleach.sanitize(input("Enter Amount: ").strip())

        if not account_number or not amount.isdigit():
            print("Invalid input")
            return

        amount = float(amount)

        # Encrypt payment data
        payment_data={
            'account_number':account_number,
            'amount':amount
        }

        session_key = secrets.token_bytes(32)  # Fix: Generate session key as byte

        # Encrypt session key with server's public key
        encrypted_session_key = Asymmetric.encrypt_with_rsa(self.serverPublicKey, session_key)

        encrypted_payment_data=CBC.encrypt_cbc(payment_data,session_key)
        
        #signing
        sign.set_client_private_key(client.clientPrivateKey)
        signature=sign.sign_data(base64.b64encode(encrypted_payment_data).decode('utf-8'))
        en_signature=base64.b64encode(signature).decode('utf-8')
        
        # Send payment request to server
        payment_request = {
            'type': 'payment',
            'session_key': base64.b64encode(encrypted_session_key).decode(),
            'signature': en_signature,
            'payment_data': base64.b64encode(encrypted_payment_data).decode(),
            'token':self.token
        }

        client.send_request(payment_request)
        response = client.receive_response_json()
        return response



if __name__ == "__main__":



    #This code runs only when the script is executed directly. when type in terminal: py client.py
    client = Client('127.0.0.1',65432)  # Replace with the actual IP address and port
    client.connect()

    exit=0
    csr_pem, private_key = generate_csr()
    request = {'type': 'csr', 'csr': csr_pem.decode('utf-8')}
    client.send_request(request)
    response=client.receive_response_json()
    client.certificate=response



    while True:
        if exit != 0:
            break
        choice = bleach.sanitize(input("Choose an action: 1.Register  2.Login  3.Exit\n"))

#-------------------------------------------------register
        if choice == '1':
            exit=1
            full_name = bleach.sanitize(input("Enter Full Name: "))
            if not full_name or not re.match(r"^[a-zA-Z0-9_]+$", full_name):
                exit=0
                print('invalid input try again (only letters,numbers,_)')
                continue

            user_type = bleach.sanitize(input("Enter User Type: "))
            if not user_type or not re.match(r"^[a-zA-Z]+$", user_type):
                exit=0
                print('invalid input try again (only letters)')
                continue

            phone_number = bleach.sanitize(input("Enter Phone Number: "))
            if not phone_number or len(phone_number) != 10 or not re.match(r"^\d+$", phone_number):
                exit=0
                print('invalid input try again (length must be 10)')
                continue

            car_plate = bleach.sanitize(input("Enter Car Plate: "))
            if not car_plate or len(car_plate) != 4 or not re.match(r"^\d+$", car_plate):
                exit=0
                print('invalid input try again (the length must be 4)')
                continue
            
            password = bleach.sanitize(input("Enter Password: "))
            if len(password) < 8:
                exit=0
                print('invalid input try again (the length must be 8)')
                continue

            register_request = {
                'type': 'register',
                'full_name': full_name,
                'user_type': user_type,
                'phone_number': phone_number,
                'car_plate': car_plate,
                'password': password
            }
            client.send_request(register_request)
            register_response=client.receive_response_json()
            
            client.token=register_response['token']
            client.role=register_response['role']
            client.full_name=full_name
            
            print(register_response)
            if register_response['status']=='error':
                exit=2

#-------------------------------------------------login
        elif choice == '2':
            exit=1
            full_name = bleach.sanitize(input("Enter full_name: "))
            if not full_name or not re.match(r"^[a-zA-Z0-9_]+$", full_name):
                exit=0
                print('invalid input try again (only letters,numbers,_)')
                continue

            password = bleach.sanitize(input("Enter Password: "))

            login_request = {
                'type': 'login',
                'full_name': full_name,
                'password': password
            }
            client.send_request(login_request)
            login_response=client.receive_response_json()

            client.token=login_response['token']
            client.role=login_response['role']
            client.full_name=full_name

            print(login_response)
            if login_response['status']=='error':
                exit=2

#-------------------------------------------------exit
        elif choice == '3':
            cur_user=db.get_user_from_token(client.token)
            db.update_user_token(cur_user[0],'#')
            exit=2
        else:
            print("invalid choice try again")


    if exit != 2:
        exit=0
        client.generate_session_key(client.full_name)
        handshake_response=client.perform_handshake()
        if handshake_response['status'] == 'error':
            print(handshake_response)
            exit=1


    while True:
       if exit != 0:
            break
       choice = bleach.sanitize(input("Choose a service: 1.reserveParking  2.viewLogs  3.Exit\n"))
       
#-------------------------------------------------reserveParking
       if choice == '1':
            exit=1            
            parkings=db.get_all_parkings()#only available
            for parking in parkings:
                print(parking[1],'  ')

            parking_number=0
            while True:
                parking_number = bleach.sanitize(input("choose parking number: "))
                if not parking_number or not re.match(r"^\d+$", parking_number):
                    exit=0
                    print('invalid input try again')
                    continue
                ok=0
                for parking in parkings:
                    if parking[1] == parking_number:
                        ok=1
                        break
                if ok:
                    break
            
            time = bleach.sanitize(input("Enter time: "))
            ReserveInfo={
                'parking_number': parking_number,
                'time': time
            }

            encrypted_data = CBC.encrypt_cbc(ReserveInfo, client.sessionKey)
            encrypted_info = base64.b64encode(encrypted_data).decode('utf-8')
            
            #signing
            sign.set_client_private_key(client.clientPrivateKey)
            signature=sign.sign_data(encrypted_info)
            en_signature=base64.b64encode(signature).decode('utf-8')
            
            ReserveParking_request = {
                'encrypt_info': encrypted_info,
                'signature': en_signature,
                'type': 'checkParking',
                'token':client.token
            }
            client.send_request(ReserveParking_request)

            ReserveParking_response=client.receive_response_json()
            
            response=ReserveParking_response

            if ReserveParking_response['state']==1:
                paymentResponse=client.make_payment_client()
                response=paymentResponse
                #print('res= ',paymentResponse)
                if paymentResponse['state']==1:
                    ReserveParking_request = {
                    'encrypt_info': encrypted_info,
                    'type': 'reserveParking',
                    'token':client.token
                    }
                    client.send_request(ReserveParking_request)
                    response=client.receive_response_json() 
            else:
                exit=2

            print(response)
            if ReserveParking_response['status']=='error':
                exit=2

#-------------------------------------------------viewLogs
       if choice == '2':
           exit=1
           viewLogs_request = {
                'type': 'viewLogs',
                'token': client.token,
            }
           client.send_request(viewLogs_request)
           viewLogs_response=client.receive_response_json()
           
           #print('Logs= ')
           #print(viewLogs_response)

#-------------------------------------------------exit
       elif choice == '3':
            cur_user=db.get_user_from_token(client.token)
            db.update_user_token(cur_user[0],'#')
            exit=2
       else:
            print("invalid choice try again")


    client.close()      
    
