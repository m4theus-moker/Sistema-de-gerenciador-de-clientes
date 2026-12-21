
import os
import smtplib

from email.message import EmailMessage
from dotenv import load_dotenv

load_dotenv()

EMAIL_REMETENTE = os.getenv("EMAIL_REMETENTE")
EMAIL_SENHA = os.getenv("EMAIL_SENHA")

email = EmailMessage()
email["From"] = EMAIL_REMETENTE
email["To"] = "matheusmotalvesdias@gmail.com"
email["Subject"] = "Teste do Sistema Flask"

email.set_content(
    "Olá! O envio de e-mail pelo Python funcionou."
)

try:
    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as servidor:
        servidor.login(EMAIL_REMETENTE, EMAIL_SENHA)
        servidor.send_message(email)

    print("E-mail enviado com sucesso!")

except Exception as erro:
    print("Erro ao enviar e-mail:", erro)
