import requests
from bs4 import BeautifulSoup

s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]

login_resp = s.post("http://localhost:8080/login.php", data={
    "username": "admin",
    "password": "password",
    "Login": "Login",
    "user_token": token
})

print("Login POST status:", login_resp.status_code)
print("Final URL:", login_resp.url)

if "login.php" in login_resp.url:
    print("FAILED: Still on login page.")
else:
    print("SUCCESS: Logged in!")