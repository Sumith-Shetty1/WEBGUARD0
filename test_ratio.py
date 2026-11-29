import requests
from bs4 import BeautifulSoup

s = requests.Session()

# 1. GET the login page to grab the session cookie and user_token
login_page = s.get('http://localhost:8080/login.php')
soup = BeautifulSoup(login_page.text, 'html.parser')

# 2. Extract the hidden user_token value
token_input = soup.find('input', {'name': 'user_token'})
if not token_input:
    print("Could not find user_token on the login page.")
    exit(1)
user_token = token_input['value']
print(f"Found user_token: {user_token}")

# 3. POST with credentials AND the token
login_data = {
    'username': 'admin',
    'password': 'password',
    'Login': 'Login',
    'user_token': user_token
}
s.post('http://localhost:8080/login.php', data=login_data)

# 4. Verify login success
base_url = 'http://localhost:8080/vulnerabilities/sqli/?id=1&Submit=Submit'
resp = s.get(base_url)

print('Final URL:', resp.url)
if 'login.php' in resp.url:
    print('STATUS: FAILED to login.')
    print('Response snippet:', resp.text[:300])
else:
    print('STATUS: SUCCESS! Logged into SQLi page.')
    print('Page size:', len(resp.text))