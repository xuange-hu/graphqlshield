# graphqlshield


[![ci](https://github.com/xuange-hu/graphqlshield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/graphqlshield/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/graphqlshield/releases/tag/v1)

GraphQL query depth/cost guard。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

Tokenization instead of full parsing keeps the guard small and predictable for untrusted input. / Fragment spreads are resolved into a graph; a DFS finds cycles before resolver execution.

## 三步跑通

```bash
cd graphqlshield
python -m pip install "graphqlshield @ git+https://github.com/xuange-hu/graphqlshield@v1"
python -m graphqlshield --query config/example.graphql
python -m graphqlshield --query config/example.graphql --format json
python -m graphqlshield --query config/example.graphql --max-depth 5 --alias-limit 3
```

第一条命令输出：

```text
graphqlshield report
  tokens      : 26
  max depth   : 6
  fields      : 9
  findings    : 0
  note: query stayed within all configured limits; absence of findings is not proof of safety
  note: token-level guard is intentionally cheap; run it before opening a resolver
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制 findings 退出码；解析或 I/O 错误固定退出 2。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- Tokenization instead of full parsing keeps the guard small and predictable for untrusted input.
- Fragment spreads are resolved into a graph; a DFS finds cycles before resolver execution.
- Alias amplification is detected per target field, defeating naive field-count limits.

## 许可

MIT
