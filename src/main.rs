use actix_identity::{Identity, IdentityMiddleware};
use actix_session::{SessionMiddleware, config::PersistentSession, storage::RedisSessionStore};
use actix_web::{
    App, Error, HttpMessage, HttpRequest, HttpResponse, HttpServer, Responder,
    body::BoxBody,
    cookie::{Key, time::Duration},
    dev::{ServiceRequest, ServiceResponse},
    middleware::{Next, from_fn},
    web::{self, Data},
};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use serde::{Deserialize, Serialize};
use sqlx::{SqlitePool, prelude::FromRow};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let conn = db().await;
    let key = Key::generate();
    let session_store = RedisSessionStore::new("redis://127.0.0.1:6379")
        .await
        .unwrap();
    HttpServer::new(move || {
        App::new()
            .app_data(Data::new(conn.clone()))
            .wrap(IdentityMiddleware::builder().build())
            .wrap(
                SessionMiddleware::builder(session_store.clone(), key.clone())
                    .session_lifecycle(
                        PersistentSession::default().session_ttl(Duration::hours(24)),
                    )
                    .build(),
            )
            .service(
                web::scope("")
                    .route("/", web::get().to(index))
                    .route("/login", web::post().to(login))
                    .route("/register", web::post().to(register))
                    .route("/logout", web::get().to(logout)),
            )
            .service(
                web::scope("/api")
                    .wrap(from_fn(auth))
                    .route("/protected", web::get().to(protected)),
            )
    })
    .bind("127.0.0.1:3000")?
    .run()
    .await
}

//db connection block
//connect witht the database CREATE a table if not exists
async fn db() -> SqlitePool {
    let pool = sqlx::sqlite::SqlitePool::connect("sqlite://db.sqlite")
        .await
        .unwrap();

    sqlx::query(
        " CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            password TEXT
        )",
    )
    .execute(&pool)
    .await
    .unwrap();

    pool
}

//use to hash the password using argon2
fn hashed_password(password: String) -> String {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(&password.as_bytes(), &salt)
        .unwrap()
        .to_string()
}

//use to verify_password using argon2
fn verify_password(
    password: String,
    hpassword: String,
) -> Result<(), argon2::password_hash::Error> {
    let argon2 = Argon2::default();

    let parsed_hash = PasswordHash::new(&hpassword)?;

    argon2.verify_password(password.as_bytes(), &parsed_hash)
}

async fn register(
    pool: web::Data<SqlitePool>,
    user_request: web::Json<UserRequest>,
) -> impl Responder {
    let hashed = hashed_password(user_request.password.clone());

    let result = sqlx::query("INSERT INTO users (username, password) VALUES (?1, ?2)")
        .bind(&user_request.username)
        .bind(&hashed)
        .execute(pool.get_ref())
        .await;

    match result {
        Ok(_) => HttpResponse::Ok().body("User registered successfully"),

        Err(sqlx::Error::Database(db_err)) => {
            // Handle UNIQUE constraint violation
            if db_err.message().contains("UNIQUE") {
                HttpResponse::BadRequest().body("User with this username already exists")
            } else {
                HttpResponse::InternalServerError().body("Database error")
            }
        }

        Err(_) => HttpResponse::InternalServerError().body("Something went wrong"),
    }
}
async fn login(
    pool: web::Data<SqlitePool>,
    user_request: web::Json<UserRequest>,
    req: HttpRequest,
) -> impl Responder {
    if user_request.username.trim() == "" || user_request.password.trim() == "" {
        HttpResponse::Ok().body("username and password must not be empty")
    } else {
        let rows: Vec<UserSql> = sqlx::query_as("SELECT * FROM users WHERE username = ?1")
            .bind(&user_request.username)
            .fetch_all(pool.get_ref())
            .await
            .unwrap();
        if rows.len() == 0 {
            HttpResponse::NotFound().body("User not found!")
        } else {
            match verify_password(user_request.password.clone(), rows[0].password.clone()) {
                Ok(_) => {
                    Identity::login(&req.extensions(), user_request.username.clone().into())
                        .unwrap();
                    HttpResponse::Ok().body("login successfully!!")
                }
                Err(_) => HttpResponse::Unauthorized().body("Password is incorrect"),
            }
        }
    }
}

async fn logout(id: Option<Identity>) -> impl Responder {
    if let Some(id) = id {
        id.logout();
        HttpResponse::Ok().body("logout successfully!")
    } else {
        HttpResponse::BadRequest().body("logout failed!")
    }
}

async fn index() -> impl Responder {
    HttpResponse::Ok().body("Hello World")
}

async fn protected(req: HttpRequest) -> impl Responder {
    match req.extensions().get::<String>().clone() {
        Some(user) => {
            let msg = format!("hello {}, Welcome", user);
            HttpResponse::Ok().body(msg)
        }
        _ => HttpResponse::NotFound().body("No user!"),
    }
}

async fn auth(
    id: Option<Identity>,
    req: ServiceRequest,
    next: Next<BoxBody>,
) -> Result<ServiceResponse<BoxBody>, Error> {
    if let Some(id) = id {
        let usr = id.id().unwrap();
        req.extensions_mut().insert(usr);
        next.call(req).await
    } else {
        Ok(req.into_response(HttpResponse::Unauthorized().body("You are Unauthorized")))
    }
}

//user struct to get the data of the user
#[derive(Deserialize)]
struct UserRequest {
    username: String,
    password: String,
}

//user structto CREATE verify and login user
#[derive(FromRow, Serialize)]
struct UserSql {
    id: i32,
    username: String,
    password: String,
}
