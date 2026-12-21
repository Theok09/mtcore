use mtcore_protocol::generated::{GENERATED_CONSTRUCTORS, ids};

#[test]
fn generated_ids_match_the_vendored_schema() {
    let schema = mtcore_schema::Schema::embedded().expect("schema");
    let generated = GENERATED_CONSTRUCTORS;
    assert!(generated >= 2000, "generated {generated}");
    for (identifier, id) in [
        ("dcOption", ids::DC_OPTION),
        ("config", ids::CONFIG),
        ("messageEmpty", ids::MESSAGE_EMPTY),
        ("updates.difference", ids::UPDATES_DIFFERENCE),
        ("help.getConfig", ids::HELP_GET_CONFIG),
        ("upload.saveFilePart", ids::UPLOAD_SAVE_FILE_PART),
        ("upload.getFile", ids::UPLOAD_GET_FILE),
        ("auth.sendCode", ids::AUTH_SEND_CODE),
        ("messages.sendMessage", ids::MESSAGES_SEND_MESSAGE),
    ] {
        let constructor = schema.resolve(identifier).expect(identifier);
        assert_eq!(constructor.id, id, "{identifier}");
    }
}
