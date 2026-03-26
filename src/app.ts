import express from 'express';
import session from 'express-session';

const app = express();
app.use(express.json());
app.use(
  session({
    secret: process.env.SECRET ?? "dev-environment",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      maxAge: 1000 * 60 * 10, // 10Min
    }
  })
);



