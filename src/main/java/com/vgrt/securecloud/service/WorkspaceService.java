package com.vgrt.securecloud.service;

import com.vgrt.securecloud.entity.FileRecord;
import com.vgrt.securecloud.entity.UserAccount;
import com.vgrt.securecloud.entity.Workspace;
import com.vgrt.securecloud.entity.WorkspaceMember;
import com.vgrt.securecloud.repository.FileRecordRepository;
import com.vgrt.securecloud.repository.UserAccountRepository;
import com.vgrt.securecloud.repository.WorkspaceMemberRepository;
import com.vgrt.securecloud.repository.WorkspaceRepository;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class WorkspaceService {
    private static final Set<String> ASSIGNABLE_ROLES = Set.of("ADMIN", "MEMBER", "VIEWER");
    private static final String CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final WorkspaceRepository workspaces;
    private final WorkspaceMemberRepository members;
    private final FileRecordRepository files;
    private final UserAccountRepository users;
    private final FileService fileService;
    private final AuditService audit;
    private final PasswordEncoder passwordEncoder;

    public record CreatedWorkspace(Workspace workspace, String plainAccessKey) {}

    public record WorkspaceSummary(
            Long id,
            String workspaceCode,
            String name,
            String description,
            String ownerUsername,
            String myRole,
            long memberCount,
            long fileCount,
            Instant createdAt
    ) {}

    public record WorkspaceDetail(
            Workspace workspace,
            String myRole,
            boolean canManageMembers,
            boolean canUpload,
            boolean canDeleteAny,
            List<WorkspaceMember> members,
            List<FileRecord> files
    ) {}

    public WorkspaceService(WorkspaceRepository workspaces, WorkspaceMemberRepository members,
                            FileRecordRepository files, UserAccountRepository users,
                            FileService fileService, AuditService audit,
                            PasswordEncoder passwordEncoder) {
        this.workspaces = workspaces;
        this.members = members;
        this.files = files;
        this.users = users;
        this.fileService = fileService;
        this.audit = audit;
        this.passwordEncoder = passwordEncoder;
    }

    private String generateCode() {
        StringBuilder sb = new StringBuilder("WS-");
        for (int i = 0; i < 6; i++) {
            sb.append(CODE_CHARS.charAt(RANDOM.nextInt(CODE_CHARS.length())));
        }
        return sb.toString();
    }

    private String generateAccessKey() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            sb.append(CODE_CHARS.charAt(RANDOM.nextInt(CODE_CHARS.length())));
        }
        return sb.toString();
    }

    @Transactional
    public CreatedWorkspace createWorkspace(String username, String name, String description) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Workspace name is required.");
        }
        String cleanName = name.trim();
        if (cleanName.length() > 100) {
            throw new IllegalArgumentException("Workspace name must be 100 characters or fewer.");
        }
        String cleanDesc = (description == null) ? "" : description.trim();
        if (cleanDesc.length() > 400) {
            cleanDesc = cleanDesc.substring(0, 400);
        }
        UserAccount owner = users.findByUsername(username).orElseThrow();
        String code = generateCode();
        while (workspaces.findByWorkspaceCode(code).isPresent()) {
            code = generateCode();
        }
        String plainKey = generateAccessKey();
        Workspace ws = workspaces.save(new Workspace(cleanName, cleanDesc, owner, code, passwordEncoder.encode(plainKey)));
        members.save(new WorkspaceMember(ws, owner, "OWNER"));
        audit.record(username, "WORKSPACE_CREATE", ws.getId().toString(), "SUCCESS",
                "Created organization workspace '" + cleanName + "' (" + code + ")");
        return new CreatedWorkspace(ws, plainKey);
    }

    @Transactional
    public Workspace joinWorkspaceByKey(String username, String workspaceCode, String accessKey) {
        if (workspaceCode == null || workspaceCode.isBlank() || accessKey == null || accessKey.isBlank()) {
            throw new IllegalArgumentException("Both Workspace ID and Access Key are required.");
        }
        String cleanCode = workspaceCode.trim().toUpperCase(Locale.ROOT);
        String cleanKey = accessKey.trim().toUpperCase(Locale.ROOT);
        Workspace ws = workspaces.findByWorkspaceCode(cleanCode).orElse(null);
        if (ws == null || !passwordEncoder.matches(cleanKey, ws.getAccessKeyHash())) {
            audit.record(username, "WORKSPACE_JOIN_KEY", cleanCode, "DENIED",
                    "Invalid Workspace ID or Access Key");
            throw new IllegalArgumentException("Invalid Workspace ID or Access Key.");
        }
        UserAccount user = users.findByUsername(username).orElseThrow();
        if (members.findByWorkspace_IdAndUser_Id(ws.getId(), user.getId()).isEmpty()) {
            members.save(new WorkspaceMember(ws, user, "MEMBER"));
            audit.record(username, "WORKSPACE_JOIN_KEY", ws.getId().toString(), "SUCCESS",
                    "Joined workspace '" + ws.getName() + "' (" + cleanCode + ") using access key");
        }
        return ws;
    }

    @Transactional
    public String regenerateAccessKey(String actorUsername, Long workspaceId) {
        WorkspaceMember actor = requireAdminOrOwner(actorUsername, workspaceId, "WORKSPACE_KEY_ROTATE");
        String newKey = generateAccessKey();
        Workspace ws = actor.getWorkspace();
        ws.setAccessKeyHash(passwordEncoder.encode(newKey));
        workspaces.save(ws);
        audit.record(actorUsername, "WORKSPACE_KEY_ROTATE", workspaceId.toString(), "SUCCESS",
                "Rotated access key for workspace '" + ws.getName() + "'");
        return newKey;
    }

    @Transactional(readOnly = true)
    public List<WorkspaceSummary> listUserWorkspaces(String username) {
        return members.findAllByUser_UsernameOrderByJoinedAtDesc(username).stream()
                .map(m -> {
                    Workspace ws = m.getWorkspace();
                    return new WorkspaceSummary(
                            ws.getId(),
                            ws.getWorkspaceCode(),
                            ws.getName(),
                            ws.getDescription(),
                            ws.getOwner().getUsername(),
                            m.getRole(),
                            members.countByWorkspace_Id(ws.getId()),
                            files.countByWorkspace_Id(ws.getId()),
                            ws.getCreatedAt()
                    );
                }).toList();
    }

    @Transactional(readOnly = true)
    public WorkspaceDetail getWorkspaceDetail(String username, Long workspaceId) {
        WorkspaceMember membership = requireMember(username, workspaceId, "WORKSPACE_ACCESS");
        Workspace ws = membership.getWorkspace();
        // Force eager read of owner username inside transaction
        ws.getOwner().getUsername();
        String role = membership.getRole();
        boolean canManageMembers = "OWNER".equals(role) || "ADMIN".equals(role);
        boolean canUpload = canManageMembers || "MEMBER".equals(role);
        List<WorkspaceMember> memberList = members.findAllByWorkspace_IdOrderByJoinedAtAsc(workspaceId);
        memberList.forEach(m -> m.getUser().getUsername());
        List<FileRecord> fileList = files.findAllByWorkspace_IdOrderByCreatedAtDesc(workspaceId);
        fileList.forEach(f -> f.getOwner().getUsername());
        return new WorkspaceDetail(ws, role, canManageMembers, canUpload, canManageMembers, memberList, fileList);
    }

    @Transactional
    public void addMember(String actorUsername, Long workspaceId, String targetUsername, String role) {
        WorkspaceMember actor = requireAdminOrOwner(actorUsername, workspaceId, "WORKSPACE_MEMBER_ADD");
        if (targetUsername == null || targetUsername.isBlank()) {
            throw new IllegalArgumentException("Username is required.");
        }
        String normalizedTarget = targetUsername.trim().toLowerCase(Locale.ROOT);
        String normalizedRole = (role == null) ? "MEMBER" : role.trim().toUpperCase(Locale.ROOT);
        if (!ASSIGNABLE_ROLES.contains(normalizedRole)) {
            throw new IllegalArgumentException("Invalid role. Choose ADMIN, MEMBER, or VIEWER.");
        }
        UserAccount targetUser = users.findByUsername(normalizedTarget)
                .orElseThrow(() -> new IllegalArgumentException("User '" + normalizedTarget + "' does not exist."));
        if (members.findByWorkspace_IdAndUser_Id(workspaceId, targetUser.getId()).isPresent()) {
            throw new IllegalArgumentException("User '" + normalizedTarget + "' is already a member of this workspace.");
        }
        members.save(new WorkspaceMember(actor.getWorkspace(), targetUser, normalizedRole));
        audit.record(actorUsername, "WORKSPACE_MEMBER_ADD", workspaceId.toString(), "SUCCESS",
                "Added '" + normalizedTarget + "' to workspace with role " + normalizedRole);
    }

    @Transactional
    public void updateMemberRole(String actorUsername, Long workspaceId, Long memberId, String newRole) {
        requireAdminOrOwner(actorUsername, workspaceId, "WORKSPACE_ROLE_UPDATE");
        String normalizedRole = (newRole == null) ? "" : newRole.trim().toUpperCase(Locale.ROOT);
        if (!ASSIGNABLE_ROLES.contains(normalizedRole)) {
            throw new IllegalArgumentException("Invalid role. Choose ADMIN, MEMBER, or VIEWER.");
        }
        WorkspaceMember target = members.findById(memberId)
                .filter(m -> m.getWorkspace().getId().equals(workspaceId))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Member not found"));
        if ("OWNER".equals(target.getRole())) {
            throw new IllegalArgumentException("The workspace OWNER role cannot be changed.");
        }
        String oldRole = target.getRole();
        target.setRole(normalizedRole);
        members.save(target);
        audit.record(actorUsername, "WORKSPACE_ROLE_UPDATE", workspaceId.toString(), "SUCCESS",
                "Changed role for '" + target.getUser().getUsername() + "' from " + oldRole + " to " + normalizedRole);
    }

    @Transactional
    public void removeMember(String actorUsername, Long workspaceId, Long memberId) {
        requireAdminOrOwner(actorUsername, workspaceId, "WORKSPACE_MEMBER_REMOVE");
        WorkspaceMember target = members.findById(memberId)
                .filter(m -> m.getWorkspace().getId().equals(workspaceId))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Member not found"));
        if ("OWNER".equals(target.getRole())) {
            throw new IllegalArgumentException("The workspace OWNER cannot be removed.");
        }
        String removedUsername = target.getUser().getUsername();
        members.delete(target);
        audit.record(actorUsername, "WORKSPACE_MEMBER_REMOVE", workspaceId.toString(), "SUCCESS",
                "Removed '" + removedUsername + "' from workspace");
    }

    public FileRecord uploadFile(String username, Long workspaceId, String originalName, String contentType, byte[] content) throws Exception {
        WorkspaceMember member = requireMember(username, workspaceId, "WORKSPACE_FILE_UPLOAD");
        if ("VIEWER".equals(member.getRole())) {
            audit.record(username, "WORKSPACE_FILE_UPLOAD", workspaceId.toString(), "DENIED",
                    "VIEWER role attempted file upload");
            throw new IllegalArgumentException("Viewers have read-only access and cannot upload files.");
        }
        return fileService.uploadToWorkspace(username, member.getWorkspace(), originalName, contentType, content);
    }

    public FileService.DownloadedFile downloadFile(String username, Long workspaceId, Long fileId) throws Exception {
        requireMember(username, workspaceId, "WORKSPACE_FILE_DOWNLOAD");
        FileRecord record = files.findByIdAndWorkspace_Id(fileId, workspaceId).orElse(null);
        if (record == null) {
            audit.record(username, "WORKSPACE_FILE_DOWNLOAD", String.valueOf(fileId), "DENIED",
                    "File not found in workspace " + workspaceId);
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "File not found");
        }
        return fileService.downloadRecord(username, record, "WORKSPACE_FILE_DOWNLOAD");
    }

    public boolean verifyFile(String username, Long workspaceId, Long fileId) {
        requireMember(username, workspaceId, "WORKSPACE_INTEGRITY_CHECK");
        FileRecord record = files.findByIdAndWorkspace_Id(fileId, workspaceId).orElse(null);
        if (record == null) {
            audit.record(username, "WORKSPACE_INTEGRITY_CHECK", String.valueOf(fileId), "DENIED",
                    "File not found in workspace " + workspaceId);
            return false;
        }
        return fileService.verifyRecordIntegrity(username, record, "WORKSPACE_INTEGRITY_CHECK");
    }

    public void deleteFile(String username, Long workspaceId, Long fileId) throws Exception {
        WorkspaceMember member = requireMember(username, workspaceId, "WORKSPACE_FILE_DELETE");
        FileRecord record = files.findByIdAndWorkspace_Id(fileId, workspaceId).orElse(null);
        if (record == null) {
            audit.record(username, "WORKSPACE_FILE_DELETE", String.valueOf(fileId), "DENIED",
                    "File not found in workspace " + workspaceId);
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "File not found");
        }
        boolean isAdminOrOwner = "OWNER".equals(member.getRole()) || "ADMIN".equals(member.getRole());
        boolean isUploader = record.getOwner().getUsername().equalsIgnoreCase(username);
        if (!isAdminOrOwner && !isUploader) {
            audit.record(username, "WORKSPACE_FILE_DELETE", String.valueOf(fileId), "DENIED",
                    "Insufficient role to delete another member's file");
            throw new IllegalArgumentException("Only workspace admins, owners, or the uploader can delete this file.");
        }
        fileService.deleteRecord(username, record, "WORKSPACE_FILE_DELETE");
    }

    private WorkspaceMember requireMember(String username, Long workspaceId, String eventType) {
        return members.findByWorkspace_IdAndUser_Username(workspaceId, username).orElseThrow(() -> {
            audit.record(username, eventType, String.valueOf(workspaceId), "DENIED",
                    "User is not a member of workspace " + workspaceId);
            return new ResponseStatusException(HttpStatus.NOT_FOUND, "Workspace not found");
        });
    }

    private WorkspaceMember requireAdminOrOwner(String username, Long workspaceId, String eventType) {
        WorkspaceMember member = requireMember(username, workspaceId, eventType);
        if (!"OWNER".equals(member.getRole()) && !"ADMIN".equals(member.getRole())) {
            audit.record(username, eventType, String.valueOf(workspaceId), "DENIED",
                    "Role " + member.getRole() + " cannot manage workspace members");
            throw new IllegalArgumentException("Only workspace OWNER or ADMIN can perform this action.");
        }
        return member;
    }
}
