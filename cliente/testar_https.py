import json
import socket
import ssl
import urllib.request


HOST = "mensageiro.lab"
PORTA = 8443
RAIZ = "/publicos/raiz.pem"


# Confia na raiz do projeto e verifica o nome do servidor.
contexto = ssl.create_default_context(cafile=RAIZ)

with socket.create_connection((HOST, PORTA), timeout=5) as conexao:
    with contexto.wrap_socket(
        conexao,
        server_hostname=HOST,
    ) as tls:
        versao = tls.version()
        print("Protocolo negociado:", versao)

        if versao != "TLSv1.3":
            raise SystemExit("[FALHOU] A conexao nao usou TLS 1.3.")

print("[OK] Certificado e nome do servidor validados.")

url = f"https://{HOST}:{PORTA}/saude"

with urllib.request.urlopen(
    url,
    context=contexto,
    timeout=5,
) as resposta:
    dados = json.load(resposta)

if dados.get("status") != "ok":
    raise SystemExit("[FALHOU] Resposta inesperada do servidor.")

print("[OK] API acessada por HTTPS.")
print(dados)

# Tenta obrigar o uso de TLS 1.2, que deve ser recusado.
contexto_antigo = ssl.create_default_context(cafile=RAIZ)
contexto_antigo.minimum_version = ssl.TLSVersion.TLSv1_2
contexto_antigo.maximum_version = ssl.TLSVersion.TLSv1_2

try:
    with socket.create_connection((HOST, PORTA), timeout=5) as conexao:
        with contexto_antigo.wrap_socket(
            conexao,
            server_hostname=HOST,
        ):
            pass
except ssl.SSLError as erro:
    if "PROTOCOL_VERSION" not in str(erro).upper():
        raise SystemExit(
            f"[FALHOU] TLS 1.2 falhou por um motivo inesperado: {erro}"
        )
    print("[OK] TLS 1.2 recusado pelo servidor.")
else:
    raise SystemExit("[FALHOU] O servidor aceitou TLS 1.2.")