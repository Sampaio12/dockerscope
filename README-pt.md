# 🐳 DockerScope

**Analisador de Dockerfile & docker-compose** — um linter em Python puro, **zero dependências**, que audita a higiene e a segurança de builds de contêineres, atribui uma **nota de 0 a 100 (conceito A–F)** e gera relatórios em texto, JSON e HTML. Não precisa do daemon do Docker: o DockerScope só *lê* arquivos — nunca builda nem sobe contêiner.

> 🇬🇧 English version: [README.md](README.md)

## Por que ele existe

A maioria das vulnerabilidades de imagem e dos builds que "funcionam só na minha máquina" nasce no Dockerfile: base sem versão fixada, contêiner rodando como root, segredo gravado em camada, `curl | sh` no build, contexto gigante sem `.dockerignore`. O DockerScope pega isso *antes* do CI — rápido, offline, e com a correção sugerida em cada achado.

## Recursos

- **20 regras de Dockerfile (DS001–DS021)** — pinagem e digest, usuário root, segredos embutidos, `curl | sh`, sudo, higiene de camadas apt, `ADD` vs `COPY`, `COPY .` amplo, estágios desconhecidos no `COPY --from`, `EXPOSE` inválido, `CMD` em shell form, estágios não usados, `HEALTHCHECK`/`.dockerignore` ausentes, e mais.
- **11 regras de compose (CS000–CS010)** — `privileged: true`, mount do socket do Docker, rede host, segredos em texto puro, capabilities poderosas, imagens sem pinagem, bind mounts sensíveis.
- **Parser de Dockerfile de verdade** — continuações de linha, comentários, keywords em qualquer caixa, builds multi-stage, `ENV`/`ARG` nos formatos moderno e legado.
- **Parser YAML-subset embutido** para arquivos compose — sem PyYAML, sem dependência nenhuma.
- **Nota e conceito** — 100 menos os pesos de severidade (crítico 15, alto 10, médio 5, baixo 2), conceito de A a F.
- **Três formatos de relatório** — texto no terminal, JSON para máquinas e um dashboard HTML autocontido.
- **Exit codes prontos para CI** — `--fail-on high` reprova o pipeline quando há achado sério.
- **Gerador de `.dockerignore`** — templates por ecossistema (python, node, go, java, generic) que sempre mantêm segredos fora do contexto de build.
- **26 testes automatizados**, todos passando.

## Uso rápido

```bash
git clone https://github.com/Sampaio12/dockerscope.git
cd dockerscope
pip install .

dockerscope lint examples/Dockerfile.bad        # nota 10/100, conceito F
dockerscope lint examples/Dockerfile.good       # nota 100/100, conceito A
dockerscope compose examples/docker-compose.yml # nota 23/100, conceito F
dockerscope scan ./meu-projeto --fail-on high   # gate de CI do projeto inteiro
dockerscope ignore --ecosystem python,node     # gera um .dockerignore reforçado
```

Também roda direto da árvore de código, sem instalar:

```bash
python3 -m dockerscope lint caminho/Dockerfile --format json
```

## Testes

```bash
pip install pytest
python3 -m pytest -q   # 26 passed
```

## Princípios

- **Somente leitura e defensivo.** Analisa os *seus próprios* Dockerfiles e composes para deixá-los mais seguros. Nunca builda imagens, sobe contêineres ou contata registries.
- **Zero dependências.** Só a biblioteca padrão do Python ≥ 3.11.
- **Todo achado é acionável.** Cada regra vem com a correção concreta, não só um aviso.

## Licença

MIT © Marcelo Sampaio — ver [LICENSE](LICENSE).
