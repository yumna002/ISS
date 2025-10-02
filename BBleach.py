import bleach

class BBleach:
    def __init__(self):
        pass

    def sanitize(self,data):
        #use it as example: user_input = "<script>alert('XSS Attack!');</script>" 
        #sanitized_input = bleach.clean(user_input)
        # Sanitize data using bleach
        allowed_tags = []  # No HTML tags allowed in data
        allowed_attrs = {}  # No HTML attributes allowed
        sanitized_data = bleach.clean(data) 

        #print('data= ',data)
        #print('sanitized_data= ',sanitized_data)
        
        return sanitized_data