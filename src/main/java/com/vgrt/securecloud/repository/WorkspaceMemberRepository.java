package com.vgrt.securecloud.repository;

import com.vgrt.securecloud.entity.WorkspaceMember;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WorkspaceMemberRepository extends JpaRepository<WorkspaceMember, Long> {
    List<WorkspaceMember> findAllByUser_UsernameOrderByJoinedAtDesc(String username);
    List<WorkspaceMember> findAllByWorkspace_IdOrderByJoinedAtAsc(Long workspaceId);
    Optional<WorkspaceMember> findByWorkspace_IdAndUser_Username(Long workspaceId, String username);
    Optional<WorkspaceMember> findByWorkspace_IdAndUser_Id(Long workspaceId, Long userId);
    long countByWorkspace_Id(Long workspaceId);
}
