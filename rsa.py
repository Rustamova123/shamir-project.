from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import base64

# RSA kalitlarini yaratish (bir marta)
def get_or_create_keys():
    try:
        with open('private.pem', 'r') as f:
            private_key = RSA.import_key(f.read())
        with open('public.pem', 'r') as f:
            public_key = RSA.import_key(f.read())
    except:
        key = RSA.generate(2048)
        private_key = key
        public_key = key.publickey()
        
        with open('private.pem', 'wb') as f:
            f.write(private_key.export_key('PEM'))
        with open('public.pem', 'wb') as f:
            f.write(public_key.export_key('PEM'))
    
    return private_key, public_key

def sign_message(message):
    private_key, _ = get_or_create_keys()
    h = SHA256.new(message.encode())
    signature = pkcs1_15.new(private_key).sign(h)
    return base64.b64encode(signature).decode()

def verify_signature(message, signature):
    _, public_key = get_or_create_keys()
    try:
        h = SHA256.new(message.encode())
        pkcs1_15.new(public_key).verify(h, base64.b64decode(signature))
        return True
    except:
        return False