use std::collections::BTreeMap;
use std::fmt::Write as _;

use redzone_surface::{EntryPoint, EntryShape, Param, ParamKind, Refusal};

use crate::error::{HarnessError, Rejection};
use crate::model::{HarnessOptions, HarnessSource};

struct HandleScope<'a> {
    primary_type: &'a str,
    primary_var: &'a str,
    aux: BTreeMap<String, String>,
}

impl HandleScope<'_> {
    fn var_for(&self, handle_type: &str) -> Option<&str> {
        if strip_const(handle_type) == strip_const(self.primary_type) {
            Some(self.primary_var)
        } else {
            self.aux
                .iter()
                .find(|(candidate, _)| strip_const(candidate) == strip_const(handle_type))
                .map(|(_, var)| var.as_str())
        }
    }
}

#[allow(clippy::too_many_lines)]
pub fn synthesize(
    entry: &EntryPoint,
    options: &HarnessOptions,
) -> Result<HarnessSource, HarnessError> {
    if let Some(refusal) = entry.refusal {
        return Err(HarnessError::Refused {
            rejection: map_refusal(refusal),
        });
    }
    if let Some(cleanup) = &options.cleanup {
        validate_cleanup_identifier(cleanup)?;
    }
    if let Some(jmpbuf) = &options.jmpbuf {
        validate_jmpbuf_expression(jmpbuf)?;
    }
    let header = header_include_name(&options.header);
    if header.chars().any(|character| {
        matches!(character, '"' | '\\' | '\0' | '\r' | '\n') || character.is_control()
    }) {
        return Err(HarnessError::Unsupported {
            detail: format!(
                "header include name `{header}` contains characters that are unsafe in generated C"
            ),
        });
    }
    let version_macro = version_macro(&options.header);
    let jmpbuf_expression = options
        .jmpbuf
        .clone()
        .or_else(|| jmpbuf_expression(&options.header));
    let mut source = String::new();
    let _ = writeln!(source, "#include <stdint.h>");
    let _ = writeln!(source, "#include <stddef.h>");
    let _ = writeln!(source, "#include <stdlib.h>");
    let _ = writeln!(source, "#include <string.h>");
    let _ = writeln!(source, "#include \"{header}\"");
    if jmpbuf_expression.is_some() {
        let _ = writeln!(source, "#include <setjmp.h>");
    }
    let _ = writeln!(source);

    match entry.shape {
        EntryShape::DirectBuffer => {
            let _ = writeln!(
                source,
                "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{"
            );
            let plan = emit_entry_plan(&mut source, entry, None, "size");
            let call = format!("{}({})", entry.name, plan.args.join(", "));
            emit_entry_result(&mut source, entry, &call);
            emit_output_cleanup(&mut source, entry);
            for cleanup in &plan.cleanup {
                let _ = writeln!(source, "    {cleanup}");
            }
            let _ = writeln!(source, "    return 0;");
            let _ = writeln!(source, "}}");
        }
        EntryShape::OpaqueContext => {
            let _ = writeln!(
                source,
                "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{"
            );
            let scope = emit_handles(&mut source, entry, version_macro.as_deref())?;
            emit_jmpbuf_guard(&mut source, jmpbuf_expression.as_deref());
            let plan = emit_entry_plan(&mut source, entry, Some(&scope), "size");
            let call = format!("{}({})", entry.name, plan.args.join(", "));
            emit_entry_result(&mut source, entry, &call);
            emit_output_cleanup(&mut source, entry);
            emit_cleanup(&mut source, entry, options);
            for cleanup in &plan.cleanup {
                let _ = writeln!(source, "    {cleanup}");
            }
            let _ = writeln!(source, "    return 0;");
            let _ = writeln!(source, "}}");
        }
        EntryShape::CallbackDriven => {
            let callback = entry.callback.as_ref().ok_or(HarnessError::Refused {
                rejection: Rejection::CallbackSignatureUnsupported,
            })?;
            let consumer = entry.consumer.as_ref().ok_or(HarnessError::Refused {
                rejection: Rejection::NoConsumer,
            })?;
            let _ = writeln!(source, "static const uint8_t *redzone_data;");
            let _ = writeln!(source, "static size_t redzone_size;");
            let _ = writeln!(source, "static size_t redzone_pos;");
            let _ = writeln!(source);
            emit_callback(&mut source, &callback.callback);
            let _ = writeln!(
                source,
                "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{"
            );
            let _ = writeln!(source, "    unsigned char redzone_out[4096];");
            let scope = emit_handles(&mut source, entry, version_macro.as_deref())?;
            emit_jmpbuf_guard(&mut source, jmpbuf_expression.as_deref());
            let _ = writeln!(source, "    redzone_data = data;");
            let _ = writeln!(source, "    redzone_size = size;");
            let _ = writeln!(source, "    redzone_pos = 0;");
            let setter_args = callback_arguments(&entry.params, &scope);
            let setter_call = format!("{}({})", entry.name, setter_args.join(", "));
            let _ = writeln!(source, "    (void){setter_call};");
            let consumer_args = consumer_arguments(&consumer.params, &scope);
            let consumer_call = format!("{}({})", consumer.name, consumer_args.join(", "));
            let _ = writeln!(source, "    (void){consumer_call};");
            emit_cleanup(&mut source, entry, options);
            let _ = writeln!(source, "    return 0;");
            let _ = writeln!(source, "}}");
        }
        EntryShape::Unsupported => {
            return Err(HarnessError::Refused {
                rejection: Rejection::UnsupportedShape,
            });
        }
    }

    let mut warnings = Vec::new();
    if matches!(
        entry.shape,
        EntryShape::OpaqueContext | EntryShape::CallbackDriven
    ) && options.cleanup.is_none()
        && entry.cleanup.is_none()
    {
        warnings.push(format!(
            "no cleanup function detected for `{}`; persistent fuzzing may leak the context",
            entry.name
        ));
    }
    Ok(HarnessSource {
        source,
        header: options.header.clone(),
        entry: entry.name.clone(),
        warnings,
    })
}

fn emit_handles<'a>(
    source: &mut String,
    entry: &'a EntryPoint,
    version_macro: Option<&str>,
) -> Result<HandleScope<'a>, HarnessError> {
    let producer = entry.producer.as_ref().ok_or(HarnessError::Refused {
        rejection: Rejection::NoProducer,
    })?;
    let primary_type = entry
        .opaque_type
        .as_deref()
        .ok_or_else(|| HarnessError::Unsupported {
            detail: "entry point has no opaque handle parameter".to_owned(),
        })?;
    let handle_param = entry
        .params
        .iter()
        .find(|param| param.kind == ParamKind::OpaqueHandle)
        .ok_or_else(|| HarnessError::Unsupported {
            detail: "entry point has no opaque handle parameter".to_owned(),
        })?;
    let empty_scope = HandleScope {
        primary_type,
        primary_var: "NULL",
        aux: BTreeMap::new(),
    };
    let args = producer_arguments(&producer.params, &empty_scope, version_macro);
    let _ = writeln!(
        source,
        "    {} redzone_ctx = {}({});",
        handle_param.type_name,
        producer.name,
        args.join(", ")
    );
    let _ = writeln!(source, "    if (redzone_ctx == NULL) {{ return 0; }}");

    let mut scope = HandleScope {
        primary_type,
        primary_var: "redzone_ctx",
        aux: BTreeMap::new(),
    };
    for (index, aux) in entry.aux_producers.iter().enumerate() {
        let var = format!("redzone_aux{index}");
        let args = producer_arguments(&aux.producer.params, &scope, version_macro);
        let _ = writeln!(
            source,
            "    {} {var} = {}({});",
            aux.handle_type,
            aux.producer.name,
            args.join(", ")
        );
        let _ = writeln!(source, "    if ({var} == NULL) {{ return 0; }}");
        scope.aux.insert(aux.handle_type.clone(), var);
    }
    Ok(scope)
}

fn emit_jmpbuf_guard(source: &mut String, expression: Option<&str>) {
    if let Some(expression) = expression {
        let _ = writeln!(source, "    if (setjmp({expression}) != 0) {{ return 0; }}");
    }
}

fn emit_cleanup(source: &mut String, entry: &EntryPoint, options: &HarnessOptions) {
    let cleanup = options
        .cleanup
        .as_deref()
        .or_else(|| entry.cleanup.as_ref().map(|cleanup| cleanup.name.as_str()));
    if let Some(cleanup) = cleanup {
        let _ = writeln!(source, "    {cleanup}(redzone_ctx);");
    }
}

fn producer_arguments(
    params: &[Param],
    scope: &HandleScope<'_>,
    version_macro: Option<&str>,
) -> Vec<String> {
    params
        .iter()
        .map(|param| match param.kind {
            ParamKind::OpaqueHandle => scope
                .var_for(&param.canonical)
                .map_or_else(|| "NULL".to_owned(), ToOwned::to_owned),
            ParamKind::Buffer if is_version_param(param) => {
                version_macro.map_or_else(|| "\"\"".to_owned(), ToOwned::to_owned)
            }
            ParamKind::Callback => "NULL".to_owned(),
            ParamKind::Length => {
                let name = param.name.to_ascii_lowercase();
                if ["size", "len", "count", "max"]
                    .iter()
                    .any(|needle| name.contains(needle))
                {
                    "65536".to_owned()
                } else {
                    "0".to_owned()
                }
            }
            ParamKind::Buffer
            | ParamKind::InputText
            | ParamKind::OutputPointer
            | ParamKind::OutputLength
            | ParamKind::Other
            | ParamKind::Integer => null_argument(param),
        })
        .collect()
}

struct EntryPlan {
    args: Vec<String>,
    cleanup: Vec<String>,
}

fn emit_entry_plan(
    source: &mut String,
    entry: &EntryPoint,
    scope: Option<&HandleScope<'_>>,
    size_expr: &str,
) -> EntryPlan {
    let params = &entry.params;
    let data_index = params
        .iter()
        .enumerate()
        .find_map(|(index, param)| {
            (param.kind == ParamKind::Buffer
                && params
                    .get(index + 1)
                    .is_some_and(|next| next.kind == ParamKind::Length))
            .then_some(index)
        })
        .or_else(|| {
            params
                .iter()
                .position(|param| param.kind == ParamKind::Buffer)
        })
        .or_else(|| {
            params
                .iter()
                .position(|param| param.kind == ParamKind::InputText)
        });
    let input_length = data_index.and_then(|index| {
        params
            .get(index + 1)
            .is_some_and(|next| next.kind == ParamKind::Length)
            .then_some(index + 1)
    });
    let mut args = Vec::with_capacity(params.len());
    let mut cleanup = Vec::new();
    for (index, param) in params.iter().enumerate() {
        let value = match param.kind {
            ParamKind::Buffer if Some(index) == data_index => "data".to_owned(),
            ParamKind::InputText if Some(index) == data_index => {
                let var = format!("redzone_text{index}");
                let _ = writeln!(
                    source,
                    "    char *{var} = malloc(size + 1);\n    if ({var} == NULL) {{ return 0; }}\n    memcpy({var}, data, size);\n    {var}[size] = '\\0';"
                );
                cleanup.push(format!("free({var});"));
                var
            }
            ParamKind::Buffer | ParamKind::InputText | ParamKind::Callback => "NULL".to_owned(),
            ParamKind::Length if Some(index) == input_length => size_expr.to_owned(),
            ParamKind::Length => "0".to_owned(),
            ParamKind::OutputPointer => {
                let var = format!("redzone_out{index}");
                let ty = strip_one_pointer(&param.type_name);
                let _ = writeln!(source, "    {ty} {var} = NULL;");
                if entry.output_cleanup.is_none() && is_freeable_output(&param.canonical) {
                    cleanup.push(format!("free({var});"));
                }
                format!("&{var}")
            }
            ParamKind::OutputLength => {
                let var = format!("redzone_out_len{index}");
                let ty = strip_one_pointer(&param.type_name);
                let _ = writeln!(source, "    {ty} {var} = 0;");
                format!("&{var}")
            }
            ParamKind::OpaqueHandle => scope
                .and_then(|scope| scope.var_for(&param.canonical))
                .map_or_else(|| "NULL".to_owned(), ToOwned::to_owned),
            ParamKind::Other | ParamKind::Integer => null_argument(param),
        };
        args.push(value);
    }
    EntryPlan { args, cleanup }
}

fn emit_entry_result(source: &mut String, entry: &EntryPoint, call: &str) {
    if let Some(cleanup) = &entry.return_cleanup {
        let _ = writeln!(source, "    {} redzone_result = {call};", entry.return_type);
        let _ = writeln!(
            source,
            "    if (redzone_result != NULL) {{ {}(redzone_result); }}",
            cleanup.name
        );
    } else {
        let _ = writeln!(source, "    (void){call};");
    }
}

fn emit_output_cleanup(source: &mut String, entry: &EntryPoint) {
    let Some(cleanup) = &entry.output_cleanup else {
        return;
    };
    let outputs: Vec<(usize, &Param)> = entry
        .params
        .iter()
        .enumerate()
        .filter(|(_, param)| {
            matches!(
                param.kind,
                ParamKind::OutputPointer | ParamKind::OutputLength
            )
        })
        .collect();
    if outputs.len() != cleanup.params.len() {
        return;
    }
    let mut args = Vec::with_capacity(cleanup.params.len());
    let mut first_pointer: Option<String> = None;
    for (cleanup_param, (index, entry_param)) in cleanup.params.iter().zip(&outputs) {
        match entry_param.kind {
            ParamKind::OutputPointer => {
                let var = format!("redzone_out{index}");
                if first_pointer.is_none() {
                    first_pointer = Some(var.clone());
                }
                args.push(format!("&{var}"));
            }
            ParamKind::OutputLength => {
                args.push(format!("redzone_out_len{index}"));
            }
            _ => {
                args.push(cleanup_param.name.clone());
            }
        }
    }
    let call = format!("{}({})", cleanup.name, args.join(", "));
    let guard = first_pointer.map_or_else(
        || format!("    {call};"),
        |var| format!("    if ({var} != NULL) {{ {call}; }}"),
    );
    let _ = writeln!(source, "{guard}");
}

fn strip_one_pointer(type_name: &str) -> String {
    type_name.trim().strip_suffix('*').map_or_else(
        || type_name.trim().to_owned(),
        |stripped| stripped.trim().to_owned(),
    )
}

fn is_freeable_output(canonical: &str) -> bool {
    let lower = canonical.to_ascii_lowercase();
    lower.contains("char") || lower.contains("void")
}

fn callback_arguments(params: &[Param], scope: &HandleScope<'_>) -> Vec<String> {
    params
        .iter()
        .map(|param| match param.kind {
            ParamKind::OpaqueHandle => scope
                .var_for(&param.canonical)
                .map_or_else(|| "NULL".to_owned(), ToOwned::to_owned),
            ParamKind::Callback => "redzone_callback".to_owned(),
            ParamKind::Buffer
            | ParamKind::InputText
            | ParamKind::Length
            | ParamKind::OutputPointer
            | ParamKind::OutputLength
            | ParamKind::Other
            | ParamKind::Integer => null_argument(param),
        })
        .collect()
}

fn consumer_arguments(params: &[Param], scope: &HandleScope<'_>) -> Vec<String> {
    let buffer_length = params
        .iter()
        .enumerate()
        .find(|(index, param)| {
            *index > 0
                && param.kind == ParamKind::Length
                && params[index - 1].kind == ParamKind::Buffer
        })
        .map(|(index, _)| index);
    params
        .iter()
        .enumerate()
        .map(|(index, param)| match param.kind {
            ParamKind::OpaqueHandle => scope
                .var_for(&param.canonical)
                .map_or_else(|| "NULL".to_owned(), ToOwned::to_owned),
            ParamKind::Buffer
                if params
                    .get(index + 1)
                    .is_some_and(|next| next.kind == ParamKind::Length)
                    || ["out", "buf", "row"]
                        .iter()
                        .any(|needle| param.name.to_ascii_lowercase().contains(needle)) =>
            {
                "redzone_out".to_owned()
            }
            ParamKind::Buffer => "NULL".to_owned(),
            ParamKind::InputText | ParamKind::OutputPointer | ParamKind::OutputLength => {
                null_argument(param)
            }
            ParamKind::Length if Some(index) == buffer_length => "sizeof(redzone_out)".to_owned(),
            ParamKind::Length => "0".to_owned(),
            ParamKind::Callback => "redzone_callback".to_owned(),
            ParamKind::Other | ParamKind::Integer => null_argument(param),
        })
        .collect()
}

fn emit_callback(source: &mut String, callback: &redzone_surface::CallbackSignature) {
    let params: Vec<String> = callback
        .params
        .iter()
        .enumerate()
        .map(|(index, param)| format!("{} arg{index}", param.type_name))
        .collect();
    let _ = writeln!(
        source,
        "static {} redzone_callback({}) {{",
        callback.return_type,
        params.join(", ")
    );
    let buffer = callback
        .params
        .iter()
        .enumerate()
        .find(|(_, param)| {
            param.kind == ParamKind::Buffer
                && (param.canonical.contains("char")
                    || param.canonical.contains("uint8")
                    || param.canonical.contains("byte"))
        })
        .or_else(|| {
            callback
                .params
                .iter()
                .enumerate()
                .find(|(_, param)| param.kind == ParamKind::Buffer)
        });
    let length = callback
        .params
        .iter()
        .enumerate()
        .find(|(_, param)| param.kind == ParamKind::Length);
    if let (Some((buffer_index, _)), Some((length_index, _))) = (buffer, length) {
        let _ = writeln!(source, "    size_t redzone_n = arg{length_index};");
        let _ = writeln!(
            source,
            "    size_t redzone_remaining = redzone_size - redzone_pos;"
        );
        let _ = writeln!(
            source,
            "    if (redzone_n > redzone_remaining) redzone_n = redzone_remaining;"
        );
        let _ = writeln!(
            source,
            "    if (redzone_n > 0 && arg{buffer_index} != NULL) {{"
        );
        let _ = writeln!(
            source,
            "        memcpy(arg{buffer_index}, redzone_data + redzone_pos, redzone_n);"
        );
        let _ = writeln!(source, "    }}");
        let _ = writeln!(source, "    redzone_pos += redzone_n;");
        if callback.return_type != "void" {
            let _ = writeln!(source, "    return ({})redzone_n;", callback.return_type);
        }
    } else if callback.return_type != "void" {
        let _ = writeln!(source, "    return 0;");
    }
    let _ = writeln!(source, "}}");
    let _ = writeln!(source);
}

fn strip_const(value: &str) -> &str {
    value.trim().trim_start_matches("const ").trim_start()
}

fn is_version_param(param: &Param) -> bool {
    param.name.to_ascii_lowercase().contains("ver")
}

pub(crate) fn header_include_name(header: &std::path::Path) -> String {
    let Some(file_name) = header.file_name().and_then(|name| name.to_str()) else {
        return header.to_string_lossy().into_owned();
    };
    for ancestor in header.ancestors().skip(1) {
        if ancestor.file_name().and_then(|name| name.to_str()) == Some("include")
            && let Ok(relative) = header.strip_prefix(ancestor)
        {
            return relative.to_string_lossy().replace('\\', "/");
        }
    }
    file_name.to_owned()
}

fn version_macro(header: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(header).ok()?;
    for line in text.lines() {
        let Some(rest) = define_body(line) else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let name = parts.next()?;
        if name.contains("VER_STRING") && rest.contains('"') {
            return Some(name.to_owned());
        }
    }
    None
}

fn jmpbuf_expression(header: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(header).ok()?;
    for line in text.lines() {
        let Some(rest) = define_body(line) else {
            continue;
        };
        let name = rest.split(['(', ' ', '\t']).next().unwrap_or_default();
        if name.to_ascii_lowercase().contains("jmpbuf") && rest.contains('(') {
            return Some(format!("{name}(redzone_ctx)"));
        }
    }
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("jmp_buf") {
            continue;
        }
        let field = parts.next()?.trim_end_matches(';');
        if !field.is_empty() && field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Some(format!("redzone_ctx->{field}"));
        }
    }
    None
}

fn define_body(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let rest = line.strip_prefix('#')?.trim_start();
    rest.strip_prefix("define ")
}

fn null_argument(param: &Param) -> String {
    if param.type_name.contains('*') {
        "NULL".to_owned()
    } else if param.name.to_ascii_lowercase().contains("proto") {
        "1".to_owned()
    } else {
        "0".to_owned()
    }
}

fn map_refusal(refusal: Refusal) -> Rejection {
    match refusal {
        Refusal::UnsizedTextParam => Rejection::UnsizedTextParam,
        Refusal::UnsupportedShape => Rejection::UnsupportedShape,
        Refusal::NoProducer => Rejection::NoProducer,
        Refusal::ProducerNeedsInput => Rejection::ProducerNeedsInput,
        Refusal::NoConsumer => Rejection::NoConsumer,
        Refusal::CallbackSignatureUnsupported => Rejection::CallbackSignatureUnsupported,
        Refusal::NotInPublicHeader => Rejection::NotInPublicHeader,
        Refusal::NoEntryPoints => Rejection::NoEntryPoint,
    }
}

fn validate_cleanup_identifier(cleanup: &str) -> Result<(), HarnessError> {
    let mut characters = cleanup.chars();
    let Some(first) = characters.next() else {
        return Err(HarnessError::Unsupported {
            detail: "--cleanup must be a C identifier".to_owned(),
        });
    };
    let valid = (first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_');
    if valid {
        Ok(())
    } else {
        Err(HarnessError::Unsupported {
            detail: format!("--cleanup `{cleanup}` must match ^[A-Za-z_][A-Za-z0-9_]*$"),
        })
    }
}

fn validate_jmpbuf_expression(expression: &str) -> Result<(), HarnessError> {
    if expression.trim().is_empty()
        || expression
            .chars()
            .any(|character| matches!(character, '\r' | '\n' | ';') || character.is_control())
    {
        return Err(HarnessError::Unsupported {
            detail: "--jmpbuf must not be empty or contain CR, LF, semicolons, or control \
                     characters"
                .to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_include_preserves_include_subdirectory() {
        assert_eq!(
            header_include_name(std::path::Path::new("/src/libxml2/include/libxml/parser.h")),
            "libxml/parser.h"
        );
    }

    #[test]
    fn header_include_uses_file_name_without_include_root() {
        assert_eq!(
            header_include_name(std::path::Path::new("/src/c-ares/ares.h")),
            "ares.h"
        );
    }

    #[test]
    fn cleanup_identifier_is_strictly_validated() {
        assert!(validate_cleanup_identifier("ares_destroy").is_ok());
        assert!(validate_cleanup_identifier("_free2").is_ok());
        for value in [
            "",
            "1free",
            "free;id",
            "free()",
            "free\n",
            "free name",
            "free-name",
        ] {
            assert!(
                validate_cleanup_identifier(value).is_err(),
                "expected rejection for {value:?}"
            );
        }
    }

    #[test]
    fn jmpbuf_expression_rejects_control_injection() {
        assert!(validate_jmpbuf_expression("redzone_ctx->jmpbuf").is_ok());
        for value in [
            "",
            "ctx->jmp;\nshell",
            "ctx->jmp\r",
            "ctx->jmp;id",
            "ctx->jmp\0",
        ] {
            assert!(
                validate_jmpbuf_expression(value).is_err(),
                "expected rejection for {value:?}"
            );
        }
    }
}
