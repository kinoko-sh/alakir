use vstd::prelude::*;

verus! {
    struct Capabilities {
        wal: Option<u64>,
    }

    enum Cmd {
        WalAppend,
        WalRead,
        WalReclaim,
    }

    mod authorization {
        struct AuthorizedCmd {
            wal: u64,
            cmd: super::Cmd,
        }

        fn authorize(caps: &super::Capabilities, cmd: super::Cmd) -> (result: Option<AuthorizedCmd>) 
            ensures
                caps.wal == None ==> result == None,
                caps.wal matches Some(i) ==> result == Some(AuthorizedCmd { wal: i, cmd: cmd }),
        {
            let wal = caps.wal?;
            Some(AuthorizedCmd { wal, cmd })
        }
    }

    fn main() { }
}

