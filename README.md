# graphqlshield

GraphQL query depth/cost guard。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

Tokenization instead of full parsing keeps the guard small and predictable for untrusted input. / Fragment spreads are resolved into a graph; a DFS finds cycles before resolver execution.

## 三步跑通

```bash
cd graphqlshield
python -m pip install -e .
python -m graphqlshield --query config/example.graphql
python -m graphqlshield --query config/example.graphql --format json
python -m graphqlshield --query config/example.graphql --max-depth 5 --alias-limit 3
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制退出码。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- Tokenization instead of full parsing keeps the guard small and predictable for untrusted input.
- Fragment spreads are resolved into a graph; a DFS finds cycles before resolver execution.
- Alias amplification is detected per target field, defeating naive field-count limits.

## 许可

MIT
