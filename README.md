# SHADOW Training

Aplicativo web estático para organização de treinos e alunos. Os arquivos estão em [`shadow_training_app/`](./shadow_training_app/).

## Executar localmente

Na raiz do repositório, inicie um servidor HTTP:

```bash
python3 -m http.server 8000 --directory shadow_training_app
```

Abra `http://localhost:8000` no navegador. Para encerrar o servidor, use `Ctrl+C` no terminal em que ele foi iniciado.

O servidor HTTP é necessário para o funcionamento correto do service worker e da instalação como PWA; abrir `index.html` diretamente como arquivo não oferece esses recursos.

## Limitações de autenticação e dados

Esta versão é demonstrativa: a autenticação é validada no JavaScript do navegador e os dados ficam no `localStorage` do dispositivo. Portanto, as credenciais atuais de demonstração podem ser vistas nos arquivos e não devem ser usadas como proteção de dados reais. O aplicativo não sincroniza dados entre dispositivos.

Não coloque senhas reais no código-fonte nem publique esta versão como um serviço com contas reais. Para isso, é necessário implementar autenticação no servidor e armazenamento seguro. A senha enviada na conversa não foi adicionada ao projeto.
