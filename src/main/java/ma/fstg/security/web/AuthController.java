package ma.fstg.security.web;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * ============================================================
 *  CONTRÔLEUR WEB – Gestion des vues
 * ============================================================
 *
 *  @Controller : composant Spring qui gère les requêtes HTTP
 *               et retourne des noms de vues Thymeleaf.
 *
 *  Chaque méthode annotée @GetMapping :
 *    • écoute une URL spécifique
 *    • retourne le nom d'un fichier HTML dans /templates/
 *
 *  NOTE : Spring Security vérifie les autorisations AVANT
 *         d'atteindre ces méthodes. Si l'accès est refusé,
 *         l'utilisateur voit une erreur 403, jamais le contenu.
 */
@Controller
public class AuthController {

    // ─────────────────────────────────────────────────────────
    //  Page de connexion
    // ─────────────────────────────────────────────────────────

    /**
     * Affiche le formulaire de login.
     * URL : GET /login
     * Vue : templates/login.html
     *
     * Spring Security redirige automatiquement ici quand
     * un utilisateur non connecté tente d'accéder à une
     * ressource protégée.
     */
    @GetMapping("/login")
    public String login() {
        return "login"; // → src/main/resources/templates/login.html
    }

    // ─────────────────────────────────────────────────────────
    //  Page d'accueil (après connexion réussie)
    // ─────────────────────────────────────────────────────────

    /**
     * Page d'accueil commune à tous les utilisateurs connectés.
     * URL : GET /home
     * Vue : templates/home.html
     *
     * On récupère le nom d'utilisateur connecté depuis le
     * SecurityContext et on l'envoie à la vue via Model.
     */
    @GetMapping("/home")
    public String home(Model model) {
        // Récupération de l'utilisateur actuellement connecté
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String username = auth.getName();

        // Injection du nom dans le modèle pour l'afficher dans le HTML
        model.addAttribute("username", username);
        model.addAttribute("roles", auth.getAuthorities());

        return "home"; // → src/main/resources/templates/home.html
    }

    // ─────────────────────────────────────────────────────────
    //  Tableau de bord Administrateur
    // ─────────────────────────────────────────────────────────

    /**
     * Espace réservé aux ADMINS uniquement.
     * URL : GET /admin/dashboard
     * Vue : templates/admin-dashboard.html
     *
     * Si un USER tente d'accéder ici → Spring Security renvoie
     * une erreur 403 Forbidden avant même d'entrer ici.
     */
    @GetMapping("/admin/dashboard")
    public String adminDashboard(Model model) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        model.addAttribute("username", auth.getName());
        return "admin-dashboard"; // → templates/admin-dashboard.html
    }

    // ─────────────────────────────────────────────────────────
    //  Tableau de bord Utilisateur
    // ─────────────────────────────────────────────────────────

    /**
     * Espace accessible aux rôles USER et ADMIN.
     * URL : GET /user/dashboard
     * Vue : templates/user-dashboard.html
     */
    @GetMapping("/user/dashboard")
    public String userDashboard(Model model) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        model.addAttribute("username", auth.getName());
        return "user-dashboard"; // → templates/user-dashboard.html
    }
}
