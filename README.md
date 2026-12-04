# Mensageiro Seguro com Docker

Projeto final da disciplina de Criptografia Aplicada — PUC Goiás.

**Aluno:** Guilherme Gomes Candini  
**Matrícula:** 20191002801131

## 1. Objetivo

Implementar um mensageiro de linha de comando no qual usuários trocam mensagens cifradas de ponta a ponta e assinadas digitalmente.

O acesso acontece por HTTPS com TLS 1.3 e autenticação mútua por certificados (mTLS). Uma autoridade certificadora própria emite e revoga os certificados.

O servidor armazena pacotes de chaves públicas e envelopes cifrados. As chaves privadas dos usuários permanecem no cliente, protegidas por senha.

Os participantes utilizados na demonstração são:

- **Alice:** envia e recebe mensagens.
- **Bruno:** envia e recebe mensagens.
- **Eva:** usuária utilizada nos testes de ataque e revogação.

## 2. Tecnologias utilizadas

- Python 3.12 nos contêineres.
- Biblioteca cryptography 46.0.6.
- OpenSSL.
- nginx.
- SQLite.
- Docker e Docker Compose.
- Git.

As operações criptográficas utilizam cryptography e OpenSSL. Os algoritmos não foram implementados manualmente.

## 3. Arquitetura

O projeto possui quatro serviços:

| Serviço | Responsabilidade |
|---|---|
| ac | Criação das autoridades certificadoras, emissão e revogação de certificados. |
| proxy | HTTPS, TLS 1.3, validação dos certificados dos clientes e consulta às listas de revogação. |
| servidor | API, diretório de chaves públicas e armazenamento dos envelopes cifrados. |
| cliente | Registro de usuários, proteção das chaves, publicação, envio, recebimento e ataques de demonstração. |

A rede `mensageiro` conecta o cliente ao proxy e à AC.

A rede `interna` conecta somente o proxy e o servidor. O servidor não publica portas no computador hospedeiro.

Somente a porta `8443` do proxy é publicada, vinculada a `127.0.0.1`.

O nome utilizado pelos clientes dentro do Docker é:

```text
mensageiro.lab
```

O certificado do servidor contém esse nome no campo SAN.

## 4. Mecanismos de segurança

### Infraestrutura de certificados

- AC raiz com chave ECDSA P-384.
- Certificado raiz autoassinado com validade de 10 anos.
- AC intermediária com chave ECDSA P-256.
- Intermediária com `CA:TRUE` e `pathlen:0`.
- Certificado do servidor com finalidade `serverAuth`.
- Certificados dos usuários com finalidade `clientAuth`.
- Nome comum do certificado de usuário correspondente à sua identidade.
- Validação da assinatura dos CSRs.
- Recusa de CSRs de usuário que solicitem `CA:TRUE`.
- Registro dos certificados emitidos por número de série.
- Revogação por LCR.

A chave privada da raiz é utilizada na preparação da infraestrutura, incluindo a emissão da intermediária e da LCR inicial da raiz. As operações rotineiras de emissão e revogação utilizam a intermediária.

### Transporte

- HTTPS com TLS 1.3.
- Recusa de TLS 1.2.
- Certificado de cliente obrigatório.
- Validação da cadeia e das listas de revogação.
- Identidade do cliente encaminhada pelo proxy à API.
- Separação de rede para impedir acesso direto do cliente ao servidor.

### Chaves dos usuários

Cada usuário possui três pares de chaves:

| Chave | Finalidade |
|---|---|
| P-256 | Autenticação mTLS e vínculo das chaves públicas de mensagem à identidade certificada. |
| Ed25519 | Assinatura dos pacotes públicos e das mensagens. |
| X25519 | Acordo de chaves para cifragem de ponta a ponta. |

As três chaves privadas são armazenadas em um cofre cifrado com:

- AES-256-GCM.
- Chave derivada da senha por scrypt.
- Parâmetros scrypt: `n=32768`, `r=8`, `p=1`.
- Sal aleatório de 16 bytes.
- Nonce aleatório de 12 bytes.
- Identificador do usuário como AAD.

### Mensagens

- Nova chave X25519 efêmera para cada mensagem.
- HKDF-SHA256 para derivar a chave AES de 32 bytes.
- AES-256-GCM para cifragem autenticada.
- Cabeçalho utilizado como AAD.
- Assinatura Ed25519 sobre cabeçalho, nonce e conteúdo cifrado.
- Fixação local das impressões digitais das chaves dos contatos.
- Alerta de alteração das chaves.
- Confirmação explícita para aceitar uma mudança de chaves em um pacote válido.
- Verificação de horário e de identificadores já recebidos.

## 5. Estrutura principal

| Caminho | Conteúdo |
|---|---|
| docker-compose.yml | Serviços, redes, volumes e segredo do servidor. |
| iniciar.py | Preparação da instalação normal. |
| testes.py | Implementação da preparação e dos testes automatizados. |
| executar_testes.py | Entrada dos testes com diretório de trabalho compatível com o ambiente Windows utilizado. |
| ac/scripts/criar_ac.py | Criação da raiz, intermediária e LCRs iniciais. |
| ac/scripts/emitir_servidor.py | Emissão do certificado do servidor. |
| ac/scripts/emitir_usuario.py | Validação dos CSRs e emissão dos certificados dos usuários. |
| ac/scripts/revogar.py | Revogação por número de série e atualização da LCR. |
| proxy/nginx.conf | Configuração HTTPS e mTLS. |
| servidor/app.py | API e armazenamento SQLite. |
| cliente/cofre.py | Proteção e abertura das chaves privadas. |
| cliente/mensageiro.py | Interface de linha de comando e conexão mTLS. |
| cliente/cripto.py | Assinaturas, cifragem, validação dos pacotes e proteção contra repetição. |
| cliente/mensagens.py | Publicação, envio e recebimento pela API. |
| cliente/ataques.py | Cenários de ataque. |
| relatorio_testes.json | Relatório produzido pela execução dos testes. |

## 6. Pré-requisitos

- Docker Desktop em execução, utilizando contêineres Linux.
- Docker Compose com suporte à opção `--wait`.
- Python 3.10 ou superior no computador hospedeiro.
- Git, para clonar o repositório.
- Acesso à internet na primeira construção das imagens.

Os exemplos abaixo utilizam PowerShell no Windows e o comando `py`.

Em sistemas que utilizem `python` ou `python3`, substitua `py` pelo comando correspondente.

As dependências da aplicação são instaladas nas imagens Docker. Não é necessário instalar cryptography no Python do computador hospedeiro.

## 7. Instalação e primeira execução

Clone este repositório e abra um terminal dentro da pasta que contém `docker-compose.yml`.

Execute:

```powershell
py iniciar.py --matricula 20191002801131
```

Em uma instalação nova, o script:

1. Cria a senha do certificado do servidor.
2. Constrói e inicia os serviços necessários.
3. Cria a AC raiz e a intermediária.
4. Emite o certificado do servidor.
5. Registra Alice, Bruno e Eva.
6. Emite os certificados dos usuários.
7. Inicia o proxy com mTLS.
8. Publica os pacotes de chaves públicas.

As credenciais geradas nessa instalação ficam em:

```text
secrets/inicializacao.json
```

Esse arquivo é privado e não deve ser incluído no repositório, no ZIP de entrega ou no vídeo.

Se a instalação já estiver preparada, o script preserva os usuários, certificados, senhas e revogações existentes. Em uma instalação criada manualmente, continuam valendo as senhas definidas durante a preparação.

**Observação sobre a inicialização:** esta implementação utiliza `iniciar.py` como preparação inicial. O primeiro `docker compose up` em um clone sem segredos e certificados não substitui essa etapa.

Após a preparação, confira:

```powershell
docker compose ps
```

Os quatro serviços devem estar em execução, com o servidor indicando `healthy`.

Para iniciar novamente uma instalação já preparada:

```powershell
docker compose up -d --build
```

## 8. Comandos de utilização

Execute os comandos na pasta principal do projeto.

### Verificar acesso autenticado

```powershell
docker compose exec cliente python /app/mensageiro.py testar alice
```

Digite a senha de Alice quando solicitado.

### Verificar recusa sem certificado

```powershell
docker compose exec cliente python /app/mensageiro.py sem-certificado
```

### Publicar as chaves públicas

A inicialização automática já publica os pacotes. Para publicar novamente:

```powershell
docker compose exec cliente python /app/mensageiro.py publicar alice
```

```powershell
docker compose exec cliente python /app/mensageiro.py publicar bruno
```

```powershell
docker compose exec cliente python /app/mensageiro.py publicar eva
```

A publicação exige que o certificado do usuário continue válido.

### Enviar uma mensagem

```powershell
docker compose exec cliente python /app/mensageiro.py enviar alice bruno "Laudo de teste: resultado normal."
```

Digite a senha de Alice.

### Receber mensagens

```powershell
docker compose exec cliente python /app/mensageiro.py receber bruno
```

Digite a senha de Bruno.

### Responder

```powershell
docker compose exec cliente python /app/mensageiro.py enviar bruno alice "Recebido, Alice."
```

```powershell
docker compose exec cliente python /app/mensageiro.py receber alice
```

Os envelopes são mantidos no servidor para facilitar as demonstrações. Por isso, novas consultas também retornam envelopes antigos, que o cliente recusa como repetidos.

As mensagens decifradas são exibidas no terminal e não são armazenadas em claro pela aplicação.

## 9. Fluxo de envio e recebimento

### Envio

1. O remetente abre seu cofre.
2. Conecta ao proxy por mTLS.
3. Obtém o pacote público do destinatário.
4. Valida certificado, identidade, revogação, assinatura e vínculo das chaves.
5. Confere a impressão digital fixada localmente.
6. Gera uma chave X25519 efêmera.
7. Calcula o segredo compartilhado e deriva a chave com HKDF.
8. Cifra o texto com AES-GCM e o cabeçalho como AAD.
9. Assina o envelope com Ed25519.
10. Envia o envelope ao servidor.

### Recebimento

1. Confere se o destinatário é o próprio usuário.
2. Valida o pacote do remetente e suas chaves fixadas.
3. Verifica a assinatura Ed25519.
4. Confere o horário da mensagem.
5. Verifica se o identificador já foi recebido.
6. Decifra e verifica a integridade AES-GCM.
7. Registra o identificador localmente.
8. Exibe o texto.

A janela de horário aceita mensagens de até sete dias no passado e cinco minutos no futuro.

## 10. Testes automatizados

Execute:

```powershell
py executar_testes.py --matricula 20191002801131
```

O script cria um projeto Docker separado, com volumes e credenciais próprios.

A execução verifica:

- Criação das autoridades certificadoras.
- Emissão dos certificados.
- Recusa de CSR adulterado.
- Recusa de CSR solicitando `CA:TRUE`.
- TLS 1.3 e recusa de TLS 1.2.
- Isolamento do servidor.
- Autenticação dos usuários.
- Recusa de senha incorreta do cofre.
- Publicação das chaves.
- Troca de mensagens nos dois sentidos.
- Ausência do texto original no envelope armazenado.
- Envelopes diferentes para mensagens iguais.
- Persistência da proteção contra repetição após reiniciar o cliente.
- Separação das caixas de entrada.
- Os dez cenários de ataque.
- Revogação de Eva.
- Continuidade do acesso de Alice após a revogação.

O resultado é salvo em:

```text
relatorio_testes.json
```

A execução validada durante o desenvolvimento apresentou:

```text
APROVADOS: 50/50
TODOS OS TESTES FORAM APROVADOS.
```

O script retorna código zero em caso de sucesso e diferente de zero em caso de falha.

Ao terminar, remove somente os recursos do ambiente temporário. Os dados da instalação normal são preservados.

## 11. Cenários de ataque

| Cenário | Proteção demonstrada |
|---|---|
| sem-certificado | Recusa de conexão sem certificado de cliente. |
| ac-falsa | Recusa de certificado emitido por outra AC. |
| publicar-como-bruno | Proibição de publicar chaves em nome de outro usuário. |
| ler-servidor | Eva obtém o envelope, mas sua chave não consegue decifrá-lo. |
| adulterar | Alteração do cifrado detectada pela assinatura. |
| redirecionar | Rejeição de destinatário diferente do usuário receptor. |
| repetir | Rejeição de envelope já recebido. |
| falsificar | Assinatura de Eva não é aceita como assinatura de Alice. |
| trocar-chave | Alerta de chaves diferentes e rejeição do vínculo inválido. |
| revogado | Certificado revogado apresentado ao proxy e recusado. |

Os testes de transporte e autorização acessam o proxy e a API reais.

Os testes de envelopes adulterados utilizam uma cópia de dados reais do banco e as mesmas funções criptográficas do cliente. Isso simula dados fornecidos por um servidor comprometido.

### Preparação para ataques manuais

Envie uma mensagem de Alice para Bruno e receba-a antes de exportar a amostra.

Exporte a amostra:

```powershell
docker compose exec servidor python -c "import sqlite3,json,pathlib; b=sqlite3.connect('/dados/mensageiro.db'); pacotes={u:json.loads(p) for u,p in b.execute('SELECT usuario,pacote FROM chaves')}; envelopes=[json.loads(r[0]) for r in b.execute('SELECT envelope FROM mensagens ORDER BY numero DESC')]; e=next(x for x in envelopes if x['cabecalho']['de']=='alice' and x['cabecalho']['para']=='bruno'); pathlib.Path('/dados/amostra_ataques.json').write_text(json.dumps({'pacotes':pacotes,'envelope':e}),encoding='utf-8'); b.close()"
```

Transfira para o cliente:

```powershell
New-Item -ItemType Directory -Path dados\transferencias -Force
docker compose cp servidor:/dados/amostra_ataques.json ./dados/transferencias/amostra_ataques.json
docker compose cp ./dados/transferencias/amostra_ataques.json cliente:/tmp/amostra_ataques.json
```

Execute, por exemplo:

```powershell
docker compose exec cliente python /app/mensageiro.py atacar adulterar
```

Para consultar os cenários:

```powershell
docker compose exec cliente python /app/mensageiro.py atacar --help
```

Execute os nove primeiros cenários antes de revogar Eva. O cenário `revogado` deve ser executado após a atualização da LCR no proxy.

## 12. Revogação de Eva

Primeiro, confirme o acesso:

```powershell
docker compose exec cliente python /app/mensageiro.py testar eva
```

Obtenha o número de série:

```powershell
$serieEva = (docker compose exec -T ac openssl x509 -in /publicos/usuarios/eva.pem -noout -serial) -replace '^serial=', ''
```

Revogue:

```powershell
docker compose exec ac python /app/scripts/revogar.py $serieEva
```

Digite a senha da AC intermediária.

Valide e recarregue o nginx:

```powershell
docker compose exec proxy nginx -t
docker compose exec proxy nginx -s reload
```

Teste a recusa pelo proxy:

```powershell
docker compose exec cliente python /app/mensageiro.py atacar revogado
```

Confira que Alice continua acessando:

```powershell
docker compose exec cliente python /app/mensageiro.py testar alice
```

## 13. Justificativas das decisões criptográficas

### Por que utilizar X25519 efêmera por mensagem?

Cada envio gera um novo par efêmero, que participa da criação de um segredo compartilhado próprio daquela mensagem. Isso evita utilizar a mesma chave derivada em todos os envios.

O comprometimento de uma chave AES de mensagem não revela diretamente as chaves AES das demais mensagens.

### Por que o cabeçalho entra como AAD?

O servidor precisa identificar remetente e destinatário para encaminhar a mensagem.

O AAD permite manter essas informações visíveis e, ao mesmo tempo, protegê-las contra alterações não detectadas pelo AES-GCM.

### Por que assinar o conteúdo cifrado?

A assinatura sobre o envelope permite verificar sua autenticidade e integridade antes de tentar decifrar.

Assim, envelopes com assinatura inválida são rejeitados antes da operação de decifragem.

### Por que incluir remetente e destinatário no info da HKDF?

O campo `info` vincula a chave derivada ao protocolo e às identidades envolvidas.

O formato utilizado é:

```text
mensageiro-v1|remetente|destinatario
```

Isso separa o contexto criptográfico de diferentes participantes e direções de comunicação.

### Por que vincular as chaves ao certificado?

Uma assinatura feita por uma chave pública desconhecida não comprova, sozinha, a identidade de seu proprietário.

O projeto utiliza a chave P-256 do certificado para assinar as chaves públicas de mensagem, vinculando-as à identidade certificada pela AC.

### Por que fixar as chaves dos contatos?

A fixação permite detectar mudanças nas chaves apresentadas pelo servidor.

Um pacote inválido é recusado. Se um pacote válido apresentar chaves diferentes das conhecidas, o usuário precisa confirmar explicitamente a mudança.

## 14. Limitações

- O servidor vê metadados, como remetente, destinatário, horário e tamanho aproximado das mensagens.
- A primeira utilização das chaves de um contato depende da confiança na AC. A impressão digital pode ser conferida por um canal independente.
- O uso de uma chave efêmera do remetente não oferece sigilo futuro completo contra o comprometimento da chave X25519 permanente do destinatário.
- Não há protocolo de ratchet ou histórico completo de rotação de chaves.
- Os envelopes permanecem no servidor e são recusados como repetidos nas consultas seguintes.
- As chaves privadas descriptografadas existem em memória enquanto são utilizadas. O Python não oferece garantia de apagamento imediato de todas as cópias desses objetos.
- As LCRs possuem prazo de validade: a inicial da raiz vale um ano e a da intermediária vale 30 dias. Sua manutenção é necessária.
- A aplicação é um protótipo acadêmico e não implementa toda a infraestrutura operacional de um mensageiro de produção.
- O endpoint HTTP interno utiliza o servidor HTTP da biblioteca padrão do Python.
- As credenciais administrativas geradas pela inicialização ficam em arquivo local privado. O acesso a esse arquivo deve ser restrito.
- As mensagens informadas como argumento de comando podem permanecer no histórico do terminal local. Nas demonstrações, devem ser usados somente dados fictícios.

## 15. Arquivos que não devem ser publicados

Não incluir no Git ou no arquivo de entrega:

- Pasta `secrets`.
- Pasta `dados`.
- Arquivos `.env`.
- Chaves privadas.
- Cofres dos usuários.
- Senhas.
- Volumes Docker.
- Bancos de dados da execução.

Os certificados, chaves e dados necessários são gerados durante a preparação.

## 16. Encerramento do ambiente

Para parar os serviços preservando os volumes:

```powershell
docker compose down
```

Para iniciar novamente:

```powershell
docker compose up -d
```

O comando abaixo apaga os volumes da instalação e só deve ser utilizado quando houver intenção de descartar seus dados:

```powershell
docker compose down -v
```