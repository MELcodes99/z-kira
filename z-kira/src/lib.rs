wit_bindgen::generate!({
    world: "kira",
    path: "wit",
    additional_derives: [
        serde::Deserialize,
        serde::Serialize,
    ],
    generate_all,
});

pub mod audit;
pub mod policy;
pub mod screen;

struct Component;

#[cfg(target_arch = "wasm32")]
impl exports::z::kira::contracts::Guest for Component {
    fn screen_entity(
        req: exports::z::kira::contracts::GenericInput,
    ) -> Result<Vec<u8>, String> {
        let input = req.input.ok_or("screen-entity: missing input")?;
        screen::screen_entity(&input)
    }

    fn get_screening(
        req: exports::z::kira::contracts::GenericInput,
    ) -> Result<Vec<u8>, String> {
        let input = req.input.ok_or("get-screening: missing input")?;
        audit::get_screening(&input)
    }
}

#[cfg(target_arch = "wasm32")]
export!(Component);
