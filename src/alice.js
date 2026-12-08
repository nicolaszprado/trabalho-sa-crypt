import { readFile, writeFile } from 'node:fs/promises';
import { criarPacote } from './security.js';

async function main() {
  const args = process.argv.slice(2);
  const enviar = args[0] === '--send';
  if (enviar) args.shift();
  const mensagem = args.join(' ') || 'Olá, Bob!';
  const data = new URL('../data/', import.meta.url);
  const alicePrivada = await readFile(new URL('alice/private.pem', data), 'utf8');
  const bobPublica = await readFile(new URL('alice/bob-public.pem', data), 'utf8');
  const certificado = JSON.parse(await readFile(new URL('alice/certificate.json', data), 'utf8'));
  const pacote = criarPacote(mensagem, alicePrivada, bobPublica, certificado);
  await writeFile(new URL('packet.json', data), JSON.stringify(pacote, null, 2) + '\n', { mode: 0o600 });

  if (enviar) {
    const servidor = process.env.SERVER_URL ?? 'http://127.0.0.1:3000';
    const resposta = await fetch(`${servidor}/messages`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(pacote), signal: AbortSignal.timeout(5000), redirect: 'error',
    });
    if (!resposta.ok) throw new Error(`Servidor recusou o envio: HTTP ${resposta.status}.`);
    console.log('Pacote enviado. Execute npm run bob para receber.');
  } else {
    console.log('Pacote salvo em data/packet.json. Envie pelo requests.http ou curl.');
  }
}

main().catch((erro) => {
  console.error('Erro em Alice:', erro.message, '\nConfira o setup e o endereço do servidor.');
  process.exitCode = 1;
});
