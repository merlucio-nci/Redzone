use clang::{Entity, Type, TypeKind};

use crate::model::{CallbackSignature, Param, ParamKind};

pub(crate) struct ParamInfo {
    pub param: Param,
    pub callback: Option<CallbackSignature>,
    pub opaque_type: Option<String>,
}

pub(crate) fn classify_param(entity: &Entity) -> Option<ParamInfo> {
    let name = entity.get_name().unwrap_or_default();
    let ty = entity.get_type()?;
    let canonical = ty.get_canonical_type();
    let (kind, opaque_type, callback) = classify_type(&canonical, &name);
    Some(ParamInfo {
        param: Param {
            name,
            type_name: ty.get_display_name(),
            canonical: canonical.get_display_name(),
            kind,
        },
        callback,
        opaque_type,
    })
}

fn classify_type(
    ty: &Type<'_>,
    _name: &str,
) -> (ParamKind, Option<String>, Option<CallbackSignature>) {
    if ty.get_kind() == TypeKind::Pointer {
        let Some(pointee) = ty.get_pointee_type() else {
            return (ParamKind::Other, None, None);
        };
        let canonical = pointee.get_canonical_type();
        if matches!(
            canonical.get_kind(),
            TypeKind::CharS | TypeKind::CharU | TypeKind::SChar | TypeKind::UChar | TypeKind::Void
        ) {
            return (ParamKind::Buffer, None, None);
        }
        if canonical.get_kind() == TypeKind::Pointer {
            return (ParamKind::OutputPointer, None, None);
        }
        if is_integer(canonical.get_kind()) {
            return (ParamKind::OutputLength, None, None);
        }
        return match canonical.get_kind() {
            TypeKind::CharS
            | TypeKind::CharU
            | TypeKind::SChar
            | TypeKind::UChar
            | TypeKind::Void => (ParamKind::Buffer, None, None),
            TypeKind::FunctionPrototype | TypeKind::FunctionNoPrototype => (
                ParamKind::Callback,
                None,
                Some(callback_signature(&canonical)),
            ),
            TypeKind::Record => (
                ParamKind::OpaqueHandle,
                Some(ty.get_canonical_type().get_display_name()),
                None,
            ),
            TypeKind::Unexposed => {
                let display = canonical.get_display_name();
                if display.contains("struct") || display.contains("union") {
                    (
                        ParamKind::OpaqueHandle,
                        Some(ty.get_canonical_type().get_display_name()),
                        None,
                    )
                } else {
                    (ParamKind::Other, None, None)
                }
            }
            _ => (ParamKind::Other, None, None),
        };
    }
    if is_integer(ty.get_kind()) {
        return (ParamKind::Length, None, None);
    }
    (ParamKind::Other, None, None)
}

pub(crate) fn post_process_params(params: &mut [Param]) {
    for param in params.iter_mut() {
        if param.kind == ParamKind::Length && !is_length_name(&param.name) {
            param.kind = ParamKind::Integer;
        }
    }
    for index in 0..params.len() {
        if params[index].kind != ParamKind::Buffer {
            continue;
        }
        let canonical = params[index].canonical.to_ascii_lowercase();
        let name = params[index].name.to_ascii_lowercase();
        let adjacent_length = params
            .get(index + 1)
            .is_some_and(|param| param.kind == ParamKind::Length && is_length_name(&param.name));
        let text_like = ["name", "str", "text", "path", "host", "url", "query"]
            .iter()
            .any(|needle| name.contains(needle));
        let char_pointer = canonical.contains("char *") || canonical.contains("char*");
        let any_length = params.iter().any(|param| param.kind == ParamKind::Length);
        if char_pointer && (text_like || !any_length) && !adjacent_length {
            params[index].kind = ParamKind::InputText;
        }
    }
}

fn is_length_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "n"
        || ["len", "size", "length", "count", "bytes"]
            .iter()
            .any(|needle| lower.contains(needle))
}

fn callback_signature(ty: &Type<'_>) -> CallbackSignature {
    let return_type = ty
        .get_result_type()
        .map_or_else(|| "void".to_owned(), |ty| ty.get_display_name());
    let params = ty
        .get_argument_types()
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(index, argument)| {
            let canonical = argument.get_canonical_type();
            let (kind, _, _) = classify_type(&canonical, "arg");
            Param {
                name: format!("arg{index}"),
                type_name: argument.get_display_name(),
                canonical: canonical.get_display_name(),
                kind,
            }
        })
        .collect();
    CallbackSignature {
        return_type,
        params,
    }
}

fn is_integer(kind: TypeKind) -> bool {
    matches!(
        kind,
        TypeKind::Bool
            | TypeKind::CharS
            | TypeKind::CharU
            | TypeKind::SChar
            | TypeKind::UChar
            | TypeKind::Short
            | TypeKind::UShort
            | TypeKind::Int
            | TypeKind::UInt
            | TypeKind::Long
            | TypeKind::ULong
            | TypeKind::LongLong
            | TypeKind::ULongLong
            | TypeKind::Int128
            | TypeKind::UInt128
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn param(name: &str, canonical: &str, kind: ParamKind) -> Param {
        Param {
            name: name.to_owned(),
            type_name: canonical.to_owned(),
            canonical: canonical.to_owned(),
            kind,
        }
    }

    #[test]
    fn scalar_integers_are_not_lengths() {
        let mut params = vec![
            param("name", "const char *", ParamKind::Buffer),
            param("dnsclass", "int", ParamKind::Length),
            param("type", "int", ParamKind::Length),
            param("id", "unsigned short", ParamKind::Length),
            param("rd", "int", ParamKind::Length),
            param("buf", "unsigned char **", ParamKind::OutputPointer),
            param("buflen", "int *", ParamKind::OutputLength),
            param("max_udp_size", "int", ParamKind::Length),
        ];

        post_process_params(&mut params);

        assert_eq!(params[0].kind, ParamKind::InputText);
        assert_eq!(params[1].kind, ParamKind::Integer);
        assert_eq!(params[2].kind, ParamKind::Integer);
        assert_eq!(params[3].kind, ParamKind::Integer);
        assert_eq!(params[4].kind, ParamKind::Integer);
        assert_eq!(params[6].kind, ParamKind::OutputLength);
        assert_eq!(params[7].kind, ParamKind::Length);
    }

    #[test]
    fn adjacent_size_keeps_binary_buffer() {
        let mut params = vec![
            param("data", "const unsigned char *", ParamKind::Buffer),
            param("size", "size_t", ParamKind::Length),
        ];

        post_process_params(&mut params);

        assert_eq!(params[0].kind, ParamKind::Buffer);
        assert_eq!(params[1].kind, ParamKind::Length);
    }

    #[test]
    fn text_with_non_length_integer_becomes_input_text() {
        let mut params = vec![
            param("path", "const char *", ParamKind::Buffer),
            param("flags", "int", ParamKind::Length),
        ];

        post_process_params(&mut params);

        assert_eq!(params[0].kind, ParamKind::InputText);
        assert_eq!(params[1].kind, ParamKind::Integer);
    }
}
