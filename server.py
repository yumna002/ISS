# server.py
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography import x509
from cryptography.x509.oid import NameOID

from datetime import datetime, timedelta
import jwt
import secrets
import socket
import threading
import json
import hashlib
import pickle
import ssl
import os
from DigitalSigniture import DigitalSignature
from SQLite import SQLite  # Import the SQLite class
import binascii
import hmac
import base64
import random
import sys
import struct
from Asymmetric import Asymmetric
import CBC
import Auth
import Certificate


HOST = '127.0.0.1'  # Standard loopback interface address (localhost)
PORT = 65432
SECRET_KEY='your_secret_key'

# Paths to store keys
PRIVATE_KEY_PATH = 'private_key.pem'
PUBLIC_KEY_PATH = 'public_key.pem'

db = SQLite("iss.db")
sign = DigitalSignature()




CA_CERT = "ca_cert.pem"
CA_KEY = "ca_key.pem"



def save_keys_to_files(private_key_pem, public_key_pem):
    # Save the private key to a PEM file
    with open(PRIVATE_KEY_PATH, 'wb') as private_file:
        private_file.write(private_key_pem)

    # Save the public key to a PEM file
    with open(PUBLIC_KEY_PATH, 'wb') as public_file:
        public_file.write(public_key_pem)

def load_public_key():
    #Load and return the public key in PEM format for transfer.
    if os.path.exists(PUBLIC_KEY_PATH):
        # Load the public key from the PEM file
        with open(PUBLIC_KEY_PATH, 'rb') as public_file:
            public_key_data = public_file.read()
            return public_key_data  # Public key as PEM-encoded for transfer
    else:
        return None

def load_private_key():
    #Load and return the private key as an object for decryption.
    if os.path.exists(PRIVATE_KEY_PATH):
        # Load the private key from the PEM file
        with open(PRIVATE_KEY_PATH, 'rb') as private_file:
            private_key_data = private_file.read()
            private_key = serialization.load_pem_private_key(private_key_data, password=None)
            return private_key  # Private key object for decryption
    else:
        return None

def generate_server_keys():
# Server-side: Generate RSA keys
    # Generate a new RSA private/public key pair
    generated_keys=Asymmetric.generate_rsa_key_pair()
    public_key_pem=generated_keys['public_key_pem'] 
    private_key_pem=generated_keys['private_key_pem']
    
    # Save the generated keys to files
    save_keys_to_files(private_key_pem, public_key_pem)

    return private_key_pem, public_key_pem

def check_certificate(request):
    try:
        print('jj')
        # Extract the certificate from the request
        certificate_pem = request['certificate']['certificate']
        print('certificate_pem',certificate_pem)
        if not certificate_pem:
            return {'status': 'error', 'message': 'Certificate missing'}


        # Load the certificate
        cert = x509.load_pem_x509_certificate(certificate_pem.encode('utf-8'))
        print('cert',cert)

        print('gggg')

        # Example: Verify the certificate is signed by the CA
        with open("ca_cert.pem", "rb") as ca_file:
            ca_cert = x509.load_pem_x509_certificate(ca_file.read())
            ca_public_key = ca_cert.public_key()
            ca_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )

        print('jfj')

        # If verification passes, proceed with the request
        return {'status': 'success', 'message': 'Certificate verified', 'data': 'Processed data'}

    except Exception as e:
        return {'status': 'error', 'message': f'Certificate verification failed: {str(e)}'}


def handle_handshake(request):
    """
    Handles the handshake process
    """

    print('1')
    certificate_check=check_certificate(request)
    print('certificate_check',certificate_check)
    print('2')
    if certificate_check['status']=='error':
        print(certificate_check['status'])
        return certificate_check

    print('how are you here')
    #authenticate
    auth=Auth.is_auth(request['token'])
    if auth['state'] == 0:
        response = {'role':'', 'token':'', 'status': 'error', 'message': 'not authenticated'}
        conn.sendall(json.dumps(response).encode())

    #get the user id    
    user_id=auth['user_id']

    #update client's public key
    client_public_key=request['public_key']

    db.update_user_public_key(user_id, client_public_key)  

    

    #generate server keys
    generate_server_keys()

    # Send server's public key to the client
    server_public_key=load_public_key()

    return {'status': 'success', 'public_key': server_public_key.decode('utf-8')}  # Fix: Send public key as UTF-8 string

def handle_payment(request):
    """
    Handles the payment request from the client.
    """

    #authenticate
    auth=Auth.is_auth(request['token'])
    if auth['state'] == 0:
        response = {'role':'', 'token':'', 'status': 'error', 'message': 'not authenticated', 'state':0}
        conn.sendall(json.dumps(response).encode())

    server_private_key = load_private_key()

    # Decode the base64-encoded session key
    encrypted_session_key = base64.b64decode(request['session_key'])

    # Decrypt the session key using the server's private key
    try:
        session_key = Asymmetric.decrypt_with_rsa(server_private_key, encrypted_session_key)
    except Exception as e:
        return {'status': 'error', 'message': 'Decryption failed','state':0}


    # Decrypt payment data using the session key
    payment_data = CBC.decrypt_cbc(base64.b64decode(request['payment_data']),session_key)


    # Parse and store payment data
    payment_data = payment_data.decode('utf-8')  # Decode bytes to string
    payment_data = json.loads(payment_data) 

    #signing
    curr_user=db.get_user_from_token(request['token'])
    sign.set_client_public_key(curr_user[7].encode()) 
    sign_ok=sign.verify_signature(request['payment_data'],base64.b64decode(request['signature']))

    if sign_ok == 0:
        response = {'role':'', 'token':'', 'status': 'error', 'message': 'wrong signature','state':0}
        conn.sendall(json.dumps(response).encode())
        print('after sign2')

    db.insert_log(curr_user[0],'reserve_parking',base64.b64decode(request['signature']))

    account_number=payment_data['account_number']
    amount=payment_data['amount']
    print('accountNumber',account_number)
    print('amount',amount)

    #db.insert_payment(account_number, float(amount))

    return {'status': 'success', 'message': 'Payment processed successfully','state':1}

def generate_token(user_id, secret_key=SECRET_KEY, expires_in='1y'):
  """
  Generates a JWT token for a given user ID.
  Args:
    user_id: The unique identifier of the user.
    secret_key: The secret key used to sign the token.
    expires_in: The duration for which the token is valid (default: 24 hours).
  Returns:
    The generated JWT token as a string.
  """
  payload = {
      'user_id': user_id,
      'exp': expires_in 
  }
  return jwt.encode(payload, secret_key, algorithm='HS256')

def hash_password(password):
    # Use a strong hashing algorithm (e.g., bcrypt) for better security
    # This is a simplified example using SHA-256
    return hashlib.sha256(password.encode()).hexdigest() 

def generate_session_key(password):
    sessionKey=CBC.generate_cbc_key(password)
    #save the symmertic key for server in file
    #with open(password+"_SK.pem", "wb") as file:
    #    file.write(sessionKey)
    return sessionKey



#-----------------------------handle client-----------------------------
def handle_client(conn, addr):
    """Handles communication with a single client."""
    print(f"Connected by {addr}")
    try:
        Certificate.create_ca()
        while True:            
#-------------------------------------------------get request data
            data = conn.recv(4096).decode()
            if not data:
                break
            request = json.loads(data)


#-------------------------------------------------register
            if request['type'] == 'register':
                full_name = request['full_name']
                user_type = request['user_type']
                phone_number = request['phone_number']
                car_plate = request['car_plate']
                password = request['password']

                # Hash the password for security
                hashed_password = hash_password(password)


                # Check if user already exists
                if db.find_user_by_name(full_name):
                    response = {'role':'', 'token':'', 'status': 'error', 'message': 'user already exists'}
                else:
                    db.insert_user(full_name,hashed_password,user_type,phone_number,car_plate)
                    user=db.find_user_by_name(full_name)
                    token=generate_token(user[0])
                    db.update_user_token(user[0],token)
                    
                    response = {'role':user_type, 'token':token, 'status': 'success', 'message': 'registration successful'}


#-------------------------------------------------login
            elif request['type'] == 'login':
                full_name = request['full_name']
                password = request['password']
                hashed_password = hash_password(password)

                user=db.find_user_by_name(full_name)

                if user is None:
                    response = {'role':'', 'token':'', 'status': 'error', 'message': 'user not found'}
                    conn.sendall(json.dumps(response).encode())
                
                if hashed_password == user[2]:
                    new_token=generate_token(user[0])
                    db.update_user_token(user[0],new_token)
                    response = {'role':user[3], 'token':new_token, 'status': 'success', 'message': 'login successful'}
                else:
                    response = {'role':'', 'token':'', 'status': 'error', 'message': 'incorrect password'}
            

#-------------------------------------------------reserveParking
            elif request['type'] == 'checkParking':
                auth=Auth.is_auth(request['token'])
                if auth['state'] == 0:
                    response = {'role':'', 'token':'', 'status': 'error', 'message': 'not authenticated','state':0}
                    conn.sendall(json.dumps(response).encode())

                curr_user=db.get_user_from_token(request['token'])
                sessionKey=generate_session_key(curr_user[1])

                #signing
                sign.set_client_public_key(curr_user[7].encode())    
                sign_ok=sign.verify_signature(request['encrypt_info'],base64.b64decode(request['signature']))

                if sign_ok == 0:
                    response = {'role':'', 'token':'', 'status': 'error', 'message': 'wrong signature','state':0}
                    conn.sendall(json.dumps(response).encode())

                incrypt_info = base64.b64decode(request['encrypt_info'])
                decrypted_info=CBC.decrypt_cbc(incrypt_info,sessionKey)

                decrypted_info_str = decrypted_info.decode('utf-8')  # Decode bytes to string
                decrypted_dict = json.loads(decrypted_info_str) 

                parking_number = decrypted_dict['parking_number'] 
                time = decrypted_dict['time']

                parking=db.find_parking_by_number(parking_number)

                if parking is None:
                    response = {'status': 'error', 'message': 'parking not found','state':0}
                    conn.sendall(json.dumps(response).encode())

                if db.find_reservation(parking[1],time):
                    response = {'status': 'error', 'message': 'reservation already taken','state':0}
                else:
                    response = {'status': 'success', 'message': 'parking avaliable','state':1}

            elif request['type'] == 'payment':
                response=handle_payment(request)
                
            elif request['type'] == 'reserveParking':
                curr_user=db.get_user_from_token(request['token'])
                sessionKey=generate_session_key(curr_user[1])

                incrypt_info = base64.b64decode(request['encrypt_info'])
                decrypted_info=CBC.decrypt_cbc(incrypt_info,sessionKey)

                decrypted_info_str = decrypted_info.decode('utf-8')  # Decode bytes to string
                decrypted_dict = json.loads(decrypted_info_str) 

                parking_number = decrypted_dict['parking_number'] 
                time = decrypted_dict['time']

                parking=db.find_parking_by_number(parking_number)

                db.create_reservation(curr_user[0],parking[0],time)
                response = {'status': 'success', 'message': 'parking reservation successful','state':1}

            elif request['type'] == 'handshake':
                response=handle_handshake(request)


#-------------------------------------------------viewLogs
            elif request['type'] == 'viewLogs':
                auth=Auth.is_auth(request['token'])
                if auth['state'] == 0:
                    response = {'role':'', 'token':'', 'status': 'error', 'message': 'not authenticated'}
                    conn.sendall(json.dumps(response).encode())
                
                logs=db.get_all_logs()
                print(logs)
                response_arr=[]

                for log in logs:
                    user=db.find_user_by_id(log[1])
                    #print('user= ',user[1],'   operation= ',log[2],'   digital_signiture= ',log[3])
                    response_arr.append({'user':user[1],
                                     'operation':log[2],
                                     'digital_signiture':log[3]})

                response=logs
                print(response)

#----------------------------------------------------request Certificate
            elif request['type'] == 'csr':
                csr_pem = request['csr'].encode('utf-8')
                client_cert_pem = Certificate.issue_certificate(csr_pem)
                response = {'status': 'success', 'certificate': client_cert_pem.decode('utf-8')}
                
        
            else:
                response = {'status': 'error', 'message': 'invalid request type'}

            conn.sendall(json.dumps(response).encode()) 

    except Exception as e:
        print(f"Error handling client: {e}")
    finally:
        conn.close()



#-------------------------------------------------create a socket



server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind((HOST, PORT))
print(f"Server listening on {HOST}:{PORT}")

server_socket.listen()

while True:
    conn, addr = server_socket.accept()
   
    #create a new thread for each client connection
    thread = threading.Thread(target=handle_client, args=(conn, addr))
    thread.start()

