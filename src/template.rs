mod builtin;
#[cfg(test)]
mod tests;
mod value;

use std::io::Write;
use std::path::PathBuf;

use minijinja::{AutoEscape, Environment, ErrorKind, UndefinedBehavior};

use super::CipError;
use super::json::{Palette, Value};
use super::output::Entity;
use super::settings::Settings;

pub fn builtin(entity: Entity) -> &'static str {
    match entity {
        Entity::Ip => builtin::IP,
        Entity::Domain => builtin::DOMAIN,
        Entity::Search => builtin::SEARCH,
        Entity::Generic => builtin::GENERIC,
    }
}

fn resolve(s: &Settings, explicit: &str, entity: Entity) -> Result<(String, String), CipError> {
    let read = |path: &str| {
        std::fs::read(path)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|source| CipError::TemplateRead {
                path: path.to_string(),
                source,
            })
    };
    for path in [explicit, s.configured_template(entity.name())] {
        if !path.is_empty() {
            return Ok((read(path)?, path.to_string()));
        }
    }
    let path: PathBuf = s.templates_dir().join(format!("{}.tmpl", entity.name()));
    let shown = path.to_string_lossy().into_owned();
    match std::fs::read(&path) {
        Ok(b) => Ok((String::from_utf8_lossy(&b).into_owned(), shown)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((
            builtin(entity).to_string(),
            format!("builtin:{}", entity.name()),
        )),
        Err(source) => Err(CipError::TemplateRead {
            path: shown,
            source,
        }),
    }
}

/// Finds a template that cannot be read or parsed before a call is paid for. The text is kept for
/// `write`, since a pipe such as <(...) gives it only once.
pub fn check(s: &Settings, explicit: &str, entity: Entity) -> Result<(), CipError> {
    let (body, name) = match s.template.get() {
        Some(read) => read,
        None => {
            let read = resolve(s, explicit, entity)?;
            s.template.get_or_init(|| read)
        }
    };
    let env = environment(Palette(false));
    let template = env
        .template_from_named_str(name, body)
        .map_err(|e| failed(name, e))?;
    // A misspelt filter shows only when it runs; what else fails here may be the missing data.
    match template.render(minijinja::context! {}) {
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::UnknownFilter | ErrorKind::UnknownTest | ErrorKind::UnknownFunction
            ) =>
        {
            Err(failed(name, e))
        }
        _ => Ok(()),
    }
}

pub fn write(
    s: &Settings,
    explicit: &str,
    entity: Entity,
    data: &Value,
    limit: Option<u64>,
    pal: Palette,
) -> Result<String, CipError> {
    let (body, name) = match s.template.get() {
        Some(checked) => checked.clone(),
        None => resolve(s, explicit, entity)?,
    };
    match render(&body, &name, data, limit, pal) {
        Ok(out) => Ok(out),
        Err((partial, err)) => {
            let mut stdout = std::io::stdout().lock();
            if !partial.is_empty()
                && let Err(source) = stdout
                    .write_all(partial.as_bytes())
                    .and_then(|()| stdout.flush())
            {
                return Err(CipError::TemplateWrite { name, source });
            }
            Err(err)
        }
    }
}

fn failed(name: &str, source: minijinja::Error) -> CipError {
    CipError::Template {
        name: name.to_string(),
        source,
    }
}

fn environment(pal: Palette) -> Environment<'static> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Chainable);
    env.set_keep_trailing_newline(true);
    env.set_auto_escape_callback(|_| AutoEscape::None);
    value::add_filters(&mut env, pal);
    env
}

/// With what was written before a failure.
fn render(
    body: &str,
    name: &str,
    data: &Value,
    limit: Option<u64>,
    pal: Palette,
) -> Result<String, (String, CipError)> {
    let env = environment(pal);
    let template = env
        .template_from_named_str(name, body)
        .map_err(|e| (String::new(), failed(name, e)))?;
    let mut out = Vec::new();
    let done = template.render_captured_to(value::context(data, limit), &mut out);
    let mut text = String::from_utf8_lossy(&out).into_owned();
    if let Err(e) = done {
        return Err((text, failed(name, e)));
    }
    text.push('\n');
    Ok(text)
}
