package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/session"
	html "github.com/gofiber/template/html/v2"
	"github.com/joho/godotenv"
	"golang.org/x/oauth2"
)

func init() {
	gob.Register(UserProfile{})
}

// AppConfig holds configuration values loaded from environment
type AppConfig struct {
	AuthURL       string
	TokenURL      string
	UserInfoURL   string
	OpenIDConfig  string
	APIGatewayURL string

	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scope        string

	Port string
}

func mustLoadEnv() AppConfig {
	_ = godotenv.Load()
	cfg := AppConfig{
		AuthURL:       os.Getenv("AUTHORIZATION_URL"),
		TokenURL:      os.Getenv("TOKEN_URL"),
		UserInfoURL:   os.Getenv("USERINFO_URL"),
		OpenIDConfig:  os.Getenv("OPENID_CONFIG_URL"),
		APIGatewayURL: os.Getenv("API_GATEWAY_URL"),
		ClientID:      os.Getenv("CLIENT_ID"),
		ClientSecret:  os.Getenv("CLIENT_SECRET"),
		RedirectURI:   os.Getenv("REDIRECT_URI"),
		Scope:         os.Getenv("SCOPE"),
		Port:          os.Getenv("PORT"),
	}

	req := map[string]string{
		"AUTHORIZATION_URL": cfg.AuthURL,
		"TOKEN_URL":         cfg.TokenURL,
		"USERINFO_URL":      cfg.UserInfoURL,
		"CLIENT_ID":         cfg.ClientID,
		"CLIENT_SECRET":     cfg.ClientSecret,
		"REDIRECT_URI":      cfg.RedirectURI,
	}
	missing := []string{}
	for k, v := range req {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		log.Fatalf("Missing required env vars: %s", strings.Join(missing, ", "))
	}
	if cfg.Scope == "" {
		cfg.Scope = "openid profile email"
	}
	if cfg.Port == "" {
		cfg.Port = "8000"
	}
	return cfg
}

func newOAuth2Config(cfg AppConfig) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:  cfg.AuthURL,
			TokenURL: cfg.TokenURL,
		},
		RedirectURL: cfg.RedirectURI,
		Scopes:      strings.Fields(cfg.Scope),
	}
}

// secure random string base64url without padding
func randString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type UserProfile struct {
	Subject string `json:"sub"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Picture string `json:"picture"`
}

func main() {
	cfg := mustLoadEnv()
	oauthCfg := newOAuth2Config(cfg)

	// Template engine
	engine := html.New("./views", ".html")

	app := fiber.New(fiber.Config{Views: engine})
	app.Use(logger.New())

	// Sessions
	sessionStore := session.New(session.Config{
		CookieHTTPOnly: true,
		CookieSecure:   false, // set true if behind HTTPS
		CookieSameSite: "Lax",
		Expiration:     24 * time.Hour,
	})

	// Utilities
	requireAuth := func(c *fiber.Ctx) error {
		sess, err := sessionStore.Get(c)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).SendString("session error")
		}
		defer sess.Save()
		if sess.Get("user") == nil {
			return c.Redirect("/login")
		}
		return c.Next()
	}

	// Routes
	app.Get("/", func(c *fiber.Ctx) error {
		sess, _ := sessionStore.Get(c)
		defer sess.Save()
		return c.Render("index", fiber.Map{
			"LoggedIn": sess.Get("user") != nil,
			"User":     sess.Get("user"),
		}, "layouts/base")
	})

	app.Get("/login", func(c *fiber.Ctx) error {
		sess, err := sessionStore.Get(c)
		if err != nil {
			return c.Status(500).SendString("session error")
		}

		state, err := randString(32)
		if err != nil {
			return err
		}
		verifier, err := randString(64)
		if err != nil {
			return err
		}
		challenge := pkceChallenge(verifier)
		sess.Set("oauth_state", state)
		sess.Set("pkce_verifier", verifier)

		// Save session before redirect to ensure cookie is set in the browser
		if err := sess.Save(); err != nil {
			println(err.Error())
			return c.Status(500).SendString("failed to save session")
		}

		opts := []oauth2.AuthCodeOption{
			oauth2.SetAuthURLParam("code_challenge", challenge),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
			oauth2.SetAuthURLParam("nonce", "123"),
		}
		url := oauthCfg.AuthCodeURL(state, opts...)
		return c.Redirect(url, http.StatusFound)
	})

	app.Get("/auth/callback", func(c *fiber.Ctx) error {
		sess, err := sessionStore.Get(c)
		if err != nil {
			return c.Status(500).SendString("session error")
		}

		// Validate state
		state := c.Query("state")
		if state == "" || state != fmt.Sprint(sess.Get("oauth_state")) {
			return renderError(c, "Invalid OAuth state")
		}
		sess.Delete("oauth_state")

		code := c.Query("code")
		if code == "" {
			return renderError(c, "Missing authorization code")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		verifier := fmt.Sprint(sess.Get("pkce_verifier"))
		if verifier == "" {
			return renderError(c, "Missing PKCE verifier in session")
		}
		sess.Delete("pkce_verifier")

		tok, err := oauthCfg.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
		if err != nil {
			return renderError(c, fmt.Sprintf("Token exchange failed: %v", err))
		}

		// Fetch userinfo
		client := oauthCfg.Client(ctx, tok)
		resp, err := client.Get(cfg.UserInfoURL)
		if err != nil {
			return renderError(c, fmt.Sprintf("UserInfo request failed: %v", err))
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return renderError(c, fmt.Sprintf("UserInfo status %d", resp.StatusCode))
		}

		var profile UserProfile
		if err := json.NewDecoder(resp.Body).Decode(&profile); err != nil {
			return renderError(c, fmt.Sprintf("Decode userinfo failed: %v", err))
		}

		// Store minimal user session (use struct for easy template access)
		sess.Set("user", profile)
		// Also keep access token for API calls if needed
		sess.Set("access_token", tok.AccessToken)
		// Ensure id_token stored as string (avoid gob interface serialization issues)
		sess.Set("id_token", fmt.Sprint(tok.Extra("id_token")))

		// Persist the session before redirecting so the browser receives the cookie
		if err := sess.Save(); err != nil {
			println(err.Error())
			return c.Status(500).SendString("failed to save session")
		}

		return c.Redirect("/member")
	})

	app.Get("/member", requireAuth, func(c *fiber.Ctx) error {
		sess, _ := sessionStore.Get(c)
		defer sess.Save()
		return c.Render("member", fiber.Map{
			"LoggedIn": true,
			"User":     sess.Get("user"),
		}, "layouts/base")
	})

	app.Get("/logout", func(c *fiber.Ctx) error {
		sess, _ := sessionStore.Get(c)
		sess.Destroy()
		return c.Redirect("/")
	})

	app.Static("/static", "./public")

	log.Printf("Noones Delegated OAuth demo running: http://localhost:%s", cfg.Port)
	if err := app.Listen(":" + cfg.Port); err != nil {
		log.Fatal(err)
	}
}

func renderError(c *fiber.Ctx, msg string) error {
	return c.Status(fiber.StatusBadRequest).Render("error", fiber.Map{"Message": msg}, "layouts/base")
}
