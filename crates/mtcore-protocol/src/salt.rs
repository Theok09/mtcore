#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FutureSalt {
    pub valid_since: i32,
    pub valid_until: i32,
    pub salt: i64,
}

impl FutureSalt {
    pub fn is_valid_at(&self, unix_time: i32) -> bool {
        self.valid_since <= unix_time && unix_time < self.valid_until
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SaltBook {
    current: i64,
}

impl SaltBook {
    pub fn new(current: i64) -> Self {
        Self { current }
    }

    pub fn current(&self) -> i64 {
        self.current
    }

    pub fn adopt(&mut self, salt: i64) -> bool {
        if self.current == salt {
            return false;
        }
        self.current = salt;
        true
    }

    pub fn newest_valid<'a>(
        &self,
        salts: &'a [FutureSalt],
        unix_time: i32,
    ) -> Option<&'a FutureSalt> {
        salts
            .iter()
            .filter(|salt| salt.is_valid_at(unix_time))
            .max_by_key(|salt| salt.valid_since)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: FutureSalt = FutureSalt {
        valid_since: 100,
        valid_until: 200,
        salt: 7,
    };

    #[test]
    fn checks_future_salt_windows() {
        assert!(!SALT.is_valid_at(99));
        assert!(SALT.is_valid_at(100));
        assert!(SALT.is_valid_at(199));
        assert!(!SALT.is_valid_at(200));
    }

    #[test]
    fn tracks_the_current_salt() {
        let mut book = SaltBook::new(1);
        assert_eq!(book.current(), 1);
        assert!(book.adopt(2));
        assert_eq!(book.current(), 2);
        assert!(!book.adopt(2));
        let salts = [
            FutureSalt {
                valid_since: 300,
                valid_until: 400,
                salt: 9,
            },
            SALT,
            FutureSalt {
                valid_since: 500,
                valid_until: 600,
                salt: 11,
            },
        ];
        assert_eq!(
            book.newest_valid(&salts, 150).map(|salt| salt.salt),
            Some(7)
        );
        assert_eq!(
            book.newest_valid(&salts, 550).map(|salt| salt.salt),
            Some(11)
        );
        assert!(book.newest_valid(&salts, 50).is_none());
    }
}
