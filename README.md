# Comunicação segura — SA28S

**Professor:** Erinaldo Pereira  
**Trabalho Prático 2:** Sistema de Comunicação Segura entre Usuários

**Aluno:** Nicolas Prado

Alice protege uma mensagem, o servidor guarda o pacote e Bob valida e abre o
conteúdo. JavaScript com Node.js 22+, Express, Fetch e `node:crypto`.

## Como usar

Na raiz do projeto:

```bash
npm ci
npm run setup
npm start
```

O setup cria as chaves, o certificado de Alice e os seis pacotes de demonstração.
Se já houver identidades, reutiliza as chaves e recria somente os pacotes.
O servidor fica em `http://127.0.0.1:3000`. Deixe esse terminal aberto.

Em outro terminal, escreva sua mensagem:

```bash
npm run alice -- "Olá, Bob! Minha mensagem segura."
```

Alice salva o pacote em `data/packet.json`, sem enviá-lo. Abra
[requests.http](requests.http) e execute **Enviar minha mensagem**.
Depois receba e valide:

```bash
npm run bob
```

Bob só exibe o texto após todas as verificações. Cada execução retira a fila;
uma segunda execução mostra que não há mensagens pendentes.

### Enviar por curl ou Postman

Com o servidor ligado e o pacote gerado por Alice:

```bash
curl -i -X POST http://127.0.0.1:3000/messages \
  -H 'Content-Type: application/json' \
  --data-binary @data/packet.json
npm run bob
```

No Postman, use o mesmo método e endereço, selecione Body → raw → JSON e cole o
conteúdo completo de `data/packet.json`.

Para Alice enviar diretamente por Fetch:

```bash
npm run alice -- --send "Olá, Bob!"
npm run bob
```

### Fazer o GET manualmente

O GET retira os pacotes. Para salvar sua resposta e validar localmente:

```bash
curl -sS http://127.0.0.1:3000/messages/bob -o data/recebidas.json
npm run bob -- data/recebidas.json
```

Nesse modo, Bob lê o arquivo e não faz outro request. Também é possível salvar
a resposta do editor ou Postman nesse arquivo.

## Testar adulterações

O setup gera os seis arquivos em `data/examples/`. No `requests.http`, escolha
um POST e depois execute `npm run bob`.

| Arquivo | Resultado esperado |
| --- | --- |
| `valida.json` | Mensagem aceita |
| `conteudo-adulterado.json` | Falha na autenticação AES-GCM |
| `assinatura-adulterada.json` | Assinatura da mensagem inválida |
| `certificado-adulterado.json` | Assinatura do certificado inválida |
| `certificado-expirado.json` | Certificado expirado |
| `ca-nao-confiavel.json` | Certificado assinado por outra CA é rejeitado |

Por curl, substitua `@data/packet.json` por
`@data/examples/conteudo-adulterado.json`, por exemplo. Um POST pode retornar
`201` e Bob rejeitar a mensagem: o servidor apenas enfileira; Bob decide a confiança.
Uma rejeição faz Bob retornar código 1 e continuar processando os demais pacotes.

Testes automatizados:

```bash
npm test
```

Os testes geram suas próprias chaves em memória, sem alterar `data/`. Cobrem os
seis cenários, IV/tag adulterados, chave incorreta, hash divergente, Unicode,
validade do certificado e comunicação HTTP. Se o ambiente bloquear portas, o
teste HTTP é explicitamente marcado como ignorado; os demais continuam rodando.

## Como a segurança funciona

1. Alice calcula o **SHA-256** dos bytes UTF-8 da mensagem.
2. Assina os bytes desse hash com **RSA-PSS/SHA-256**, usando sua chave privada.
3. Gera uma chave AES de 32 bytes e um IV de 12 bytes aleatórios por mensagem.
4. Criptografa o texto com **AES-256-GCM**, obtendo ciphertext e tag de 16 bytes.
5. Protege a chave AES com a chave pública de Bob e **RSA-OAEP/SHA-256**.
6. Envia o pacote JSON por HTTP; não envia texto original ou chaves privadas.
7. Bob valida o certificado com a chave pública confiável da CA, verifica a
   assinatura, recupera a chave AES, autentica GCM e compara o hash recalculado.
8. Só então Bob aceita e exibe a mensagem.

A CA tem um par RSA próprio. Seu certificado JSON contém identidade, chave
pública, emissor, início/fim de validade e assinatura da CA. Os cinco campos do
corpo são serializados numa ordem fixa para assinatura e verificação. Bob exige
o emissor esperado, identidade `alice` e `início <= agora < fim`.

O setup fornece previamente a chave pública de Bob a Alice e a chave pública da
CA a Bob. Bob não aceita uma CA só porque o remetente a enviou ou declarou seu
nome. As chaves RSA têm 3072 bits. PSS usa salt de 32 bytes. Ao assinar o hash,
a API PSS/SHA-256 aplica seu próprio SHA-256 sobre esses bytes; a verificação
repete essa operação. Nenhum algoritmo criptográfico foi implementado à mão.

## Arquivos

```text
src/
  security.js       Hash, AES, RSA e assinatura
  certificates.js   Emissão e validação de certificados
  setup.js          Chaves e exemplos
  server.js         API Express e fila em memória
  alice.js          Prepara ou envia mensagens
  bob.js            Recebe, valida e descriptografa
test/security.test.js
requests.http
README.md
docs/roteiro-video.md
package.json
package-lock.json
```

`data/` guarda as chaves e pacotes locais e está no `.gitignore`. Chaves privadas
são criadas com permissão `0600`, em diretórios `0700` no POSIX. Os clientes não
leem a chave privada da CA e o servidor não lê arquivos de chaves.

## Rotas e limites

| Rota | Uso |
| --- | --- |
| `GET /health` | Verificar disponibilidade |
| `POST /messages` | Enfileirar pacote JSON, até 64 KiB |
| `GET /messages/bob` | Retirar todos os pacotes pendentes |
