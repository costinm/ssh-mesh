# `mesh-schema` Self-Describing Format (`mesh-api/2`)

Normative integer-tagged CBOR schema format (`api.cbor`). A schema document
is encoded with integer map keys matching the tag tables below so dynamic
gateways, CLI tools, code generators, and importers share one compact binary
representation.

# Types

## enum `TypeKind`

Kind of a declared `TypeDef`.

| Value | Name | Description |
|---:|---|---|
| 1 | `record` | Keyed struct / message with numbered fields. |
| 2 | `row` | Row record used as an array element. |
| 3 | `enum` | Signed integer enumeration. |

## enum `MapKeyKind`

Allowed map key kinds for `Field.map_key`.

| Value | Name | Description |
|---:|---|---|
| 1 | `string` | UTF-8 string keys (`map<string, V>`). |
| 2 | `int` | Signed/unsigned integer keys (`map<int, V>`). |

## `SchemaDoc`

Root schema document (`format = "mesh-api/2"`).

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `format` | `string` | `"mesh-api/2"` (`"mesh-api/1"` string-keyed form accepted on read). |
| 2 | `package` | `string` | Full package or canonical source path (e.g. `github.com/costinm/dmesh/lmesh`). |
| 3 | `version` | `string` | Schema version (matches `<component>/<version>/` cache dir). |
| 4 | `imports` | `string[]` | Referenced external packages/schemas resolved via the schema cache. |
| 5 | `components` | `Component[]` | Services / components in this schema. |
| 6 | `types` | `TypeDef[]` | Records, rows, and enums (dotted names like `Outer.Inner` for nested types). |
| 7 | `methods` | `Method[]` | RPC methods / messages. |
| 15 | `options` | `map<string,encoded>` | Format-specific hints (no parallel `x-*` keys). |

## `Component`

Service or component metadata.

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | Component name. |
| 2 | `index` | `u32` | Optional numeric component ID. |
| 3 | `doc` | `string` | Prose documentation. |
| 4 | `deprecated` | `bool` | Deprecation flag. |
| 15 | `options` | `map<string,encoded>` | Format-specific hints. |

## `TypeDef`

Named `record`, `row`, or `enum` definition.

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `kind` | `TypeKind` | `1 = record`, `2 = row`, `3 = enum`. |
| 2 | `name` | `string` | Simple or dotted nested name (`Outer.Inner`). |
| 3 | `doc` | `string` | Prose documentation. |
| 4 | `fields` | `Field[]` | Fields for `record` / `row`. |
| 5 | `values` | `EnumValue[]` | Values for `enum`. |
| 6 | `reserved_tags` | `array` | Inclusive `[start, end]` numeric ranges. |
| 7 | `reserved_names` | `string[]` | Retired field or enum names. |
| 8 | `deprecated` | `bool` | Deprecation flag. |
| 9 | `allow_alias` | `bool` | Permit duplicate enum numeric values (`enum` only). |
| 15 | `options` | `map<string,encoded>` | Format-specific hints (`"c"`, `"proto"`, ...). |

## `Field`

One tagged field of a `record`, `row`, or inline `Shape`.

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `tag` | `u32` | Wire field number. |
| 2 | `name` | `string` | Canonical field name. |
| 3 | `type` | `string` | Scalar (`bool`, `u8`..`u64`, `i8`..`i64`, `f32`, `f64`, `string`, `bytes`) or `TypeDef` name. |
| 4 | `repeated` | `bool` | Array of `type`. |
| 5 | `map_key` | `MapKeyKind` | When present, field is `map<K, type>` (`1 = string`, `2 = int`). |
| 6 | `required` | `bool` | Required field hint. |
| 7 | `default` | `encoded` | Default value. |
| 8 | `oneof` | `string` | Optional union group name (wire stays flat in enclosing `map[int, any]`). |
| 9 | `description` | `string` | Field documentation. |
| 10 | `max` | `string` | Optional size or count bound. |
| 11 | `deprecated` | `bool` | Deprecation flag. |
| 15 | `options` | `map<string,encoded>` | Format hints (`"proto"`, `"c"`, `"cbor"`, ...). |

## `EnumValue`

One named value inside an `enum`.

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `value` | `i64` | Signed integer value. |
| 2 | `name` | `string` | Enum member name. |
| 3 | `description` | `string` | Enum member description. |
| 4 | `deprecated` | `bool` | Deprecation flag. |
| 15 | `options` | `map<string,encoded>` | Format-specific hints. |

## `Method`

One RPC method or message descriptor.

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | Full `component.method` name. |
| 2 | `component` | `string` | Component name. |
| 3 | `method` | `string` | Method name. |
| 4 | `index` | `u32` | Numeric method ID. |
| 5 | `component_index` | `u32` | Optional per-method component ID override. |
| 6 | `summary` | `string` | One-line summary. |
| 7 | `doc` | `string` | Full Markdown prose. |
| 8 | `visibility` | `string` | `public` or `private`. |
| 9 | `request` | `Shape` | Request shape. |
| 10 | `response` | `Shape` | Response shape. |
| 11 | `errors` | `ErrorDef[]` | Declared error descriptors. |
| 12 | `deprecated` | `bool` | Deprecation flag. |
| 15 | `options` | `map<string,encoded>` | `"ui"`, `"tier"`, `"access"`, `"execution"`, `"timeout"`, `"idempotency"`, `"c"`, `"proto"`, `"http"`, `"dmesh-device"`, ... |

## `Shape`

Request or response payload descriptor.

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `type` | `string` | Named `TypeDef` reference when not inline. |
| 2 | `fields` | `Field[]` | Inline fields when `type` is unset. |
| 3 | `max_encoded_size` | `string` | Optional encoded size bound. |

## `ErrorDef`

Method error entry.

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | Error code or symbol name. |
| 2 | `description` | `string` | Human-readable error meaning. |
