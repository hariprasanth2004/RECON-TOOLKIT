
import os, smtplib
from email.mime.text import MIMEText
from dotenv import load_dotenv
load_dotenv()

def send_otp_email(to_email, otp):
    host=os.getenv("SMTP_HOST"); port=int(os.getenv("SMTP_PORT","587"))
    user=os.getenv("SMTP_USER"); pwd=os.getenv("SMTP_PASS"); sender=os.getenv("SMTP_SENDER", user)
    if not all([host,port,user,pwd,sender]): raise RuntimeError("SMTP env vars missing.")
    msg=MIMEText(f"Your one-time password (OTP) is: {otp}\nThis code expires in 10 minutes.")
    msg["Subject"]="Your OTP Code"; msg["From"]=sender; msg["To"]=to_email
    with smtplib.SMTP(host, port) as s:
        s.starttls(); s.login(user, pwd); s.send_message(msg)
