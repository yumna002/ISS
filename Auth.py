from SQLite import SQLite


db = SQLite("iss.db")


def is_auth(token):
    curr_user=db.get_user_from_token(token)
    if curr_user is None:
        response = {'status': 'error', 'state':0, 'user_id': curr_user[0]}
    
    if curr_user[6] != token:
        response = {'status': 'error', 'state':0, 'user_id': curr_user[0]}
    else:
        response = {'status': 'success', 'state':1, 'user_id': curr_user[0]}
    
    return response