import { parseSync, Visitor, type Class, type Expression } from "oxc-parser";

const member = (expr: Expression, object: string, property: string) =>
  expr.type === "MemberExpression" &&
  expr.object.type === "Identifier" &&
  expr.object.name === object &&
  expr.property.type === "Identifier" &&
  expr.property.name === property;

const hasReason = (fields: Expression) =>
  fields.type === "ObjectExpression" &&
  fields.properties.some((field) => {
    if (field.type !== "Property" || field.key.type !== "Identifier" || field.key.name !== "reason")
      return false;
    const value = field.value;
    if (value.type !== "CallExpression") return false;
    const first = value.arguments[0];
    if (member(value.callee, "Schema", "Literal"))
      return first?.type === "Literal" && typeof first.value === "string";
    return (
      member(value.callee, "Schema", "Literals") &&
      first?.type === "ArrayExpression" &&
      first.elements.length > 0 &&
      first.elements.every((item) => item?.type === "Literal" && typeof item.value === "string")
    );
  });

for (const file of new Bun.Glob("src/**/*.ts").scanSync(".")) {
  const source = await Bun.file(file).text();
  const { program, errors } = parseSync(file, source);
  const report = (offset: number, message: string) => {
    console.error(`${file}:${source.slice(0, offset).split("\n").length} ${message}`);
    process.exitCode = 1;
  };
  for (const error of errors) report(0, error.message);

  const checkClass = (node: Class) => {
    const base = node.superClass;
    if (!base) return;
    if (
      base.type === "CallExpression" &&
      base.callee.type === "CallExpression" &&
      member(base.callee.callee, "Schema", "TaggedError")
    ) {
      const fields = base.arguments[1];
      if (!fields || fields.type === "SpreadElement" || !hasReason(fields))
        report(node.start, "Tagged errors require a literal reason");
    } else if (
      (base.type === "Identifier" && base.name === "Error") ||
      node.id?.name.endsWith("Error")
    ) {
      report(node.start, "Use Schema.TaggedError for domain errors");
    }
  };
  new Visitor({
    ClassDeclaration: checkClass,
    ClassExpression: checkClass,
    CallExpression(node) {
      const arg = node.arguments[0];
      if (
        member(node.callee, "Effect", "fail") &&
        (arg?.type === "ObjectExpression" ||
          (arg?.type === "NewExpression" &&
            arg.callee.type === "Identifier" &&
            arg.callee.name === "Error"))
      )
        report(node.start, "Fail with a Schema.TaggedError instance");
    },
  }).visit(program);
}
