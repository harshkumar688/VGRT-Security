package com.vgrt.securecloud.controller;

import com.vgrt.securecloud.service.FileService;
import com.vgrt.securecloud.service.WorkspaceService;
import java.nio.charset.StandardCharsets;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class WorkspaceController {
    private final WorkspaceService workspaceService;
    private final FileService fileService;

    public WorkspaceController(WorkspaceService workspaceService, FileService fileService) {
        this.workspaceService = workspaceService;
        this.fileService = fileService;
    }

    private void populateCommon(Authentication auth, Model model) {
        model.addAttribute("isAuthenticated", true);
        model.addAttribute("activeNav", "workspaces");
        model.addAttribute("username", auth.getName());
        model.addAttribute("isAdmin", auth.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN")));
        model.addAttribute("files", fileService.listOwned(auth.getName()));
    }

    @GetMapping("/workspaces")
    public String listWorkspaces(Authentication auth, Model model) {
        populateCommon(auth, model);
        model.addAttribute("workspaces", workspaceService.listUserWorkspaces(auth.getName()));
        return "workspaces";
    }

    @PostMapping("/workspaces")
    public String createWorkspace(@RequestParam("name") String name,
                                  @RequestParam(value = "description", required = false) String description,
                                  Authentication auth,
                                  RedirectAttributes flash) {
        try {
            var created = workspaceService.createWorkspace(auth.getName(), name, description);
            flash.addFlashAttribute("success", "Your workspace has been successfully created! Share the Workspace ID and Access Key below with your users.");
            flash.addFlashAttribute("newWorkspaceCode", created.workspace().getWorkspaceCode());
            flash.addFlashAttribute("newAccessKey", created.plainAccessKey());
            return "redirect:/workspaces/" + created.workspace().getId();
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
            return "redirect:/workspaces";
        }
    }

    @PostMapping("/workspaces/join")
    public String joinWorkspace(@RequestParam("workspaceCode") String workspaceCode,
                                @RequestParam("accessKey") String accessKey,
                                Authentication auth,
                                RedirectAttributes flash) {
        try {
            var ws = workspaceService.joinWorkspaceByKey(auth.getName(), workspaceCode, accessKey);
            flash.addFlashAttribute("success", "Access granted! You joined workspace '" + ws.getName() + "'.");
            return "redirect:/workspaces/" + ws.getId();
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
            return "redirect:/workspaces";
        }
    }

    @PostMapping("/workspaces/{id}/regenerate-key")
    public String regenerateKey(@PathVariable Long id,
                                Authentication auth,
                                RedirectAttributes flash) {
        try {
            String newKey = workspaceService.regenerateAccessKey(auth.getName(), id);
            var detail = workspaceService.getWorkspaceDetail(auth.getName(), id);
            flash.addFlashAttribute("success", "Access Key rotated. Share the new credentials below with your users.");
            flash.addFlashAttribute("newWorkspaceCode", detail.workspace().getWorkspaceCode());
            flash.addFlashAttribute("newAccessKey", newKey);
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
        }
        return "redirect:/workspaces/" + id;
    }

    @GetMapping("/workspaces/{id}")
    public String workspaceDetail(@PathVariable Long id, Authentication auth, Model model) {
        populateCommon(auth, model);
        var detail = workspaceService.getWorkspaceDetail(auth.getName(), id);
        model.addAttribute("workspace", detail.workspace());
        model.addAttribute("myRole", detail.myRole());
        model.addAttribute("canManageMembers", detail.canManageMembers());
        model.addAttribute("canUpload", detail.canUpload());
        model.addAttribute("canDeleteAny", detail.canDeleteAny());
        model.addAttribute("members", detail.members());
        model.addAttribute("workspaceFiles", detail.files());
        return "workspace-detail";
    }

    @PostMapping("/workspaces/{id}/members")
    public String addMember(@PathVariable Long id,
                            @RequestParam("username") String username,
                            @RequestParam("role") String role,
                            Authentication auth,
                            RedirectAttributes flash) {
        try {
            workspaceService.addMember(auth.getName(), id, username, role);
            flash.addFlashAttribute("success", "Added '" + username + "' with role " + role.toUpperCase() + ".");
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
        }
        return "redirect:/workspaces/" + id;
    }

    @PostMapping("/workspaces/{id}/members/{memberId}/role")
    public String updateRole(@PathVariable Long id,
                             @PathVariable Long memberId,
                             @RequestParam("role") String role,
                             Authentication auth,
                             RedirectAttributes flash) {
        try {
            workspaceService.updateMemberRole(auth.getName(), id, memberId, role);
            flash.addFlashAttribute("success", "Member role updated to " + role.toUpperCase() + ".");
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
        }
        return "redirect:/workspaces/" + id;
    }

    @PostMapping("/workspaces/{id}/members/{memberId}/remove")
    public String removeMember(@PathVariable Long id,
                               @PathVariable Long memberId,
                               Authentication auth,
                               RedirectAttributes flash) {
        try {
            workspaceService.removeMember(auth.getName(), id, memberId);
            flash.addFlashAttribute("success", "Member removed from workspace.");
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
        }
        return "redirect:/workspaces/" + id;
    }

    @PostMapping("/workspaces/{id}/files")
    public String uploadFile(@PathVariable Long id,
                             @RequestParam("file") MultipartFile file,
                             Authentication auth,
                             RedirectAttributes flash) {
        try {
            var saved = workspaceService.uploadFile(auth.getName(), id, file.getOriginalFilename(),
                    file.getContentType(), file.getBytes());
            flash.addFlashAttribute("success", "File '" + saved.getOriginalName() + "' encrypted and shared in workspace.");
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
        }
        return "redirect:/workspaces/" + id;
    }

    @PostMapping("/workspaces/{id}/files/{fileId}/download")
    public ResponseEntity<byte[]> downloadFile(@PathVariable Long id,
                                               @PathVariable Long fileId,
                                               Authentication auth) throws Exception {
        var file = workspaceService.downloadFile(auth.getName(), id, fileId);
        var disposition = ContentDisposition.attachment()
                .filename(file.filename(), StandardCharsets.UTF_8).build();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(file.content());
    }

    @PostMapping("/workspaces/{id}/files/{fileId}/verify")
    public String verifyFile(@PathVariable Long id,
                             @PathVariable Long fileId,
                             Authentication auth,
                             RedirectAttributes flash) {
        boolean valid = workspaceService.verifyFile(auth.getName(), id, fileId);
        if (valid) {
            flash.addFlashAttribute("success", "Integrity Verified: SHA-256 hash matched and AES-GCM tag valid.");
        } else {
            flash.addFlashAttribute("error", "Integrity Warning: Cryptographic check failed or file missing.");
        }
        return "redirect:/workspaces/" + id;
    }

    @PostMapping("/workspaces/{id}/files/{fileId}/delete")
    public String deleteFile(@PathVariable Long id,
                             @PathVariable Long fileId,
                             Authentication auth,
                             RedirectAttributes flash) {
        try {
            workspaceService.deleteFile(auth.getName(), id, fileId);
            flash.addFlashAttribute("success", "Workspace file permanently purged from encrypted storage.");
        } catch (Exception ex) {
            flash.addFlashAttribute("error", ex.getMessage());
        }
        return "redirect:/workspaces/" + id;
    }
}
