import os
import sqlite3
import smtplib
import secrets
from datetime import datetime, timedelta

from email.message import EmailMessage
from contextlib import closing
from functools import wraps
from dotenv import load_dotenv

from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash


# ---------- configurações ----------

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY")

if not app.secret_key:
    raise ValueError("FLASK_SECRET_KEY não configurada no .env")

EMAIL_REMETENTE = os.getenv("EMAIL_REMETENTE")
EMAIL_SENHA = os.getenv("EMAIL_SENHA")


# ---------- conexão com banco ----------

def conectar():
    con = sqlite3.connect("banco.db")
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


# ---------- envio de email ----------

def enviar_email(destinatario, assunto, mensagem):
    if not EMAIL_REMETENTE or not EMAIL_SENHA:
        raise ValueError("As credenciais de email não foram configuradas.")

    email = EmailMessage()

    email["From"] = EMAIL_REMETENTE
    email["To"] = destinatario
    email["Subject"] = assunto

    email.set_content(mensagem)

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as servidor:
        servidor.login(EMAIL_REMETENTE, EMAIL_SENHA)
        servidor.send_message(email)


# ---------- criação das tabelas ----------


def criar_tabelas():
    with closing(conectar()) as con, con:

        # Tabela de usuários
        con.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                data_nascimento TEXT NOT NULL,
                senha TEXT NOT NULL,
                cpf TEXT NOT NULL UNIQUE
            )
        """)

        # Tabela de clientes
        con.execute("""
            CREATE TABLE IF NOT EXISTS clientes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                nome TEXT NOT NULL,
                cpf TEXT NOT NULL,
                email TEXT,
                telefone TEXT,
                data_nascimento TEXT,
                criado_em TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
                UNIQUE (usuario_id, cpf)
            )
        """)

        # Tabela de recuperação de senha
        con.execute("""
            CREATE TABLE IF NOT EXISTS recuperacao_senha (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                codigo TEXT NOT NULL,
                expiracao TEXT NOT NULL,
                FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
            )
        """)

        # Migração: adiciona usuario_id em bancos antigos que já tinham clientes.
        colunas_clientes = {
            coluna["name"]
            for coluna in con.execute("PRAGMA table_info(clientes)").fetchall()
        }

        if "usuario_id" not in colunas_clientes:
            con.execute(
                "ALTER TABLE clientes ADD COLUMN usuario_id INTEGER REFERENCES usuarios(id)"
            )

        # Se existe somente uma conta, associa a ela os clientes antigos sem proprietário.
        usuarios = con.execute("SELECT id FROM usuarios ORDER BY id").fetchall()
        if len(usuarios) == 1:
            con.execute(
                "UPDATE clientes SET usuario_id = ? WHERE usuario_id IS NULL",
                (usuarios[0]["id"],)
            )

        # Garante que o mesmo CPF possa existir em contas diferentes,
        # mas não se repita dentro da mesma conta.
        con.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_clientes_usuario_cpf
            ON clientes(usuario_id, cpf)
        """)



# ---------- proteção de rotas ----------

def login_obrigatorio(funcao):
    @wraps(funcao)
    def verificar(*args, **kwargs):
        if "usuario_id" not in session:
            return redirect(url_for("login"))

        return funcao(*args, **kwargs)

    return verificar


# ---------- cadastro e login ----------

@app.route("/", methods=["GET", "POST"])
def inicio():
    if request.method == "POST":

        if request.form["senha"] != request.form["confirmar_senha"]:
            return render_template(
                "index.html",
                erro="As senhas não conferem"
            )

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    """
                    INSERT INTO usuarios
                    (nome, email, data_nascimento, senha, cpf)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        request.form["nome"],
                        request.form["email"],
                        request.form["data_nascimento"],
                        generate_password_hash(request.form["senha"]),
                        request.form["cpf"],
                    ),
                )

        except sqlite3.IntegrityError:
            return render_template(
                "index.html",
                erro="Email ou CPF já cadastrado"
            )

        return render_template(
            "index.html",
            mensagem="Cadastro realizado com sucesso!"
        )

    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":

        with closing(conectar()) as con:
            usuario = con.execute(
                "SELECT id, senha FROM usuarios WHERE email = ?",
                (request.form["email"],),
            ).fetchone()

        if usuario and check_password_hash(
            usuario["senha"],
            request.form["senha"]
        ):
            session["usuario_id"] = usuario["id"]
            return redirect(url_for("home"))

        return render_template(
            "login.html",
            erro="Email ou senha incorretos"
        )

    return render_template("login.html")



@app.route("/Esqueceu-senha", methods=["GET", "POST"])
def Esqueceu_senha():

    if request.method == "POST":

        email = request.form["email"]

        with closing(conectar()) as con:
            usuario = con.execute(
                "SELECT id FROM usuarios WHERE email = ?",
                (email,)
            ).fetchone()

        if usuario:

            # Gerar código de 6 dígitos
            codigo = str(secrets.randbelow(900000) + 100000)

            # Validade de 10 minutos
            expiracao = (
                datetime.now() + timedelta(minutes=10)
            ).isoformat()

            # Salvar código no banco
            with closing(conectar()) as con, con:
                con.execute(
                    "DELETE FROM recuperacao_senha WHERE usuario_id = ?",
                    (usuario["id"],)
                )

                con.execute(
                    """
                    INSERT INTO recuperacao_senha
                    (usuario_id, codigo, expiracao)
                    VALUES (?, ?, ?)
                    """,
                    (
                        usuario["id"],
                        generate_password_hash(codigo),
                        expiracao
                    )
                )

            try:
                # Enviar código por e-mail
                enviar_email(
                    email,
                    "Recuperação de senha",
                    f"Seu código de recuperação é: {codigo}\n\n"
                    "Esse código é válido por 10 minutos."
                )

                # Guardar usuário que está recuperando a senha
                session["recuperacao_usuario_id"] = usuario["id"]

                # Ir para a página de verificação
                return redirect(url_for("verificacao_codigo"))

            except Exception as erro:
                print("Erro no envio:", erro)

                # Remover código caso o envio falhe
                with closing(conectar()) as con, con:
                    con.execute(
                        "DELETE FROM recuperacao_senha WHERE usuario_id = ?",
                        (usuario["id"],)
                    )

        return render_template(
            "Esqueceu_senha.html",
            mensagem="Se o e-mail estiver cadastrado, você receberá um código de recuperação."
        )

    return render_template("Esqueceu_senha.html")

@app.route("/verificacao-codigo", methods=["GET", "POST"])
def verificacao_codigo():
    if request.method == "POST":
        usuario_id = session.get("recuperacao_usuario_id")

        with closing(conectar()) as con:
            registro = con.execute(
                "SELECT codigo, expiracao FROM recuperacao_senha WHERE usuario_id = ?",
                (usuario_id,)
            ).fetchone()

        if (registro
                and datetime.now() < datetime.fromisoformat(registro["expiracao"])
                and check_password_hash(registro["codigo"], request.form["codigo"].strip())):
            session["redefinir_usuario_id"] = usuario_id
            return redirect(url_for("nova_senha"))

        return render_template("verificacao_codigo.html", erro="Código inválido ou expirado")

    return render_template("verificacao_codigo.html")

#  |-----------verificação do código----------------|


@app.route("/nova-senha", methods=["GET", "POST"])
def nova_senha():
    usuario_id = session.get("redefinir_usuario_id")

    if not usuario_id:
        return redirect(url_for("Esqueceu_senha"))

    if request.method == "POST":

        senha_digitada = request.form["nova_senha"]
        confirma_nova_senha = request.form["confirma_nova_senha"]

        if senha_digitada != confirma_nova_senha:
            return render_template(
                "nova_senha.html",
                erro="As senhas não conferem"
            )

        with closing(conectar()) as con, con:
            con.execute(
                "UPDATE usuarios SET senha = ? WHERE id = ?",
                (generate_password_hash(senha_digitada), usuario_id)
            )

            con.execute(
                "DELETE FROM recuperacao_senha WHERE usuario_id = ?",
                (usuario_id,)
            )

        session.clear()
        return redirect(url_for("login"))

    return render_template("nova_senha.html")

@app.route("/sair")
def sair():
    session.clear()
    return redirect(url_for("login"))


# ---------- gerenciamento de clientes ----------

@app.route("/home")
@login_obrigatorio
def home():
    with closing(conectar()) as con:
        clientes = con.execute(
            """
            SELECT id, nome, cpf, email, telefone
            FROM clientes
            WHERE usuario_id = ?
            ORDER BY nome
            """,
            (session["usuario_id"],)
        ).fetchall()

    return render_template("home.html", clientes=clientes)




@app.route("/clientes/novo", methods=["GET", "POST"])
@login_obrigatorio
def novo_cliente():
    if request.method == "POST":

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    """
                    INSERT INTO clientes
                    (usuario_id, nome, cpf, email, telefone, data_nascimento)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session["usuario_id"],
                        request.form["nome"],
                        request.form["cpf"],
                        request.form["email"],
                        request.form["telefone"],
                        request.form["data_nascimento"],
                    ),
                )

        except sqlite3.IntegrityError:
            return render_template(
                "novo_cliente.html",
                erro="Você já cadastrou um cliente com esse CPF"
            )

        return redirect(url_for("home"))

    return render_template("novo_cliente.html")


@app.route("/editar_clientes/<int:id>", methods=["GET", "POST"])
@login_obrigatorio
def editar_clientes(id):

    with closing(conectar()) as con:
        cliente = con.execute(
            "SELECT * FROM clientes WHERE id = ? AND usuario_id = ?",
            (id, session["usuario_id"])
        ).fetchone()

    if cliente is None:
        return redirect(url_for("home"))

    if request.method == "POST":

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    """
                    UPDATE clientes
                    SET nome = ?, cpf = ?, email = ?,
                        telefone = ?, data_nascimento = ?
                    WHERE id = ? AND usuario_id = ?
                    """,
                    (
                        request.form["nome"],
                        request.form["cpf"],
                        request.form["email"],
                        request.form["telefone"],
                        request.form["data_nascimento"],
                        id,
                        session["usuario_id"],
                    ),
                )

        except sqlite3.IntegrityError:
            return render_template(
                "editar_clientes.html",
                cliente=cliente,
                erro="Já existe um cliente com esse CPF"
            )

        return redirect(url_for("home"))

    return render_template(
        "editar_clientes.html",
        cliente=cliente
    )


# ---------- exclusão de clientes ----------

@app.route("/clientes/<int:id>/excluir", methods=["POST"])
@login_obrigatorio
def excluir_cliente(id):

    with closing(conectar()) as con, con:
        con.execute(
            "DELETE FROM clientes WHERE id = ? AND usuario_id = ?",
            (id, session["usuario_id"])
        )

    return redirect(url_for("home"))


# ---------- inicialização ----------

criar_tabelas()

if __name__ == "__main__":
    app.run(debug=True)
