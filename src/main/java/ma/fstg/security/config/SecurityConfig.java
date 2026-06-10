package ma.fstg.security.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/**
 * ============================================================
 *  CONFIGURATION DE SÉCURITÉ SPRING SECURITY
 * ============================================================
 *
 *  Cette classe définit :
 *    1. Les utilisateurs en mémoire (UserDetailsService)
 *    2. Les règles d'accès par URL et par rôle
 *    3. Le formulaire de login personnalisé
 *    4. La déconnexion
 *
 *  @Configuration : indique à Spring que cette classe contient
 *                   des beans de configuration.
 */
@Configuration
public class SecurityConfig {

    // ─────────────────────────────────────────────────────────
    //  BEAN 1 : Gestion des utilisateurs en mémoire
    // ─────────────────────────────────────────────────────────

    /**
     * UserDetailsService : Spring Security l'utilise pour charger
     * les informations d'un utilisateur à partir de son username.
     *
     * Ici, on crée deux utilisateurs en mémoire :
     *   • admin / 1234  → rôle ADMIN
     *   • user  / 1111  → rôle USER
     *
     * {noop} devant le mot de passe signifie "pas de hachage"
     * (mot de passe en clair, uniquement pour les TPs/tests).
     * En production, utiliser BCryptPasswordEncoder.
     */
    @Bean
    public UserDetailsService userDetailsService() {

        UserDetails admin = User.withUsername("admin")
                .password("{noop}1234")   // {noop} = pas de hachage
                .roles("ADMIN")           // Spring ajoute automatiquement le préfixe ROLE_
                .build();

        UserDetails user = User.withUsername("user")
                .password("{noop}1111")
                .roles("USER")
                .build();

        // InMemoryUserDetailsManager stocke les utilisateurs en RAM
        return new InMemoryUserDetailsManager(admin, user);
    }

    // ─────────────────────────────────────────────────────────
    //  BEAN 2 : Chaîne de filtres de sécurité (SecurityFilterChain)
    // ─────────────────────────────────────────────────────────

    /**
     * SecurityFilterChain : définit TOUTES les règles de sécurité HTTP.
     *
     * Spring Security intercepte chaque requête HTTP et applique
     * ces règles dans l'ordre défini.
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
            // ── 1. Règles d'autorisation par URL ──────────────────
            .authorizeHttpRequests(auth -> auth

                // Pages publiques : accessibles SANS être connecté
                .requestMatchers("/login", "/css/**").permitAll()

                // Routes /admin/** : réservées au rôle ADMIN uniquement
                .requestMatchers("/admin/**").hasRole("ADMIN")

                // Routes /user/** : accessibles aux rôles USER et ADMIN
                .requestMatchers("/user/**").hasAnyRole("USER", "ADMIN")

                // Toutes les autres pages : connexion obligatoire
                .anyRequest().authenticated()
            )

            // ── 2. Configuration du formulaire de login ───────────
            .formLogin(form -> form

                // Indique à Spring d'utiliser notre page HTML personnalisée
                .loginPage("/login")

                // URL interceptée automatiquement par Spring pour traiter le POST
                // IMPORTANT : inutile d'écrire un @PostMapping pour cette URL !
                .loginProcessingUrl("/authenticate")

                // Page de redirection après connexion réussie
                // Le paramètre "true" force toujours cette redirection
                .defaultSuccessUrl("/home", true)

                // Page de redirection si le login échoue (mauvais mot de passe)
                .failureUrl("/login?error=true")

                .permitAll() // La page de login est accessible à tous
            )

            // ── 3. Configuration de la déconnexion ────────────────
            .logout(logout -> logout

                // URL qui déclenche la déconnexion (lien "Se déconnecter")
                .logoutUrl("/logout")

                // Page de redirection après déconnexion réussie
                .logoutSuccessUrl("/login?logout=true")

                .permitAll()
            );

        return http.build();
    }
}
