package com.vgrt.securecloud.repository;

import com.vgrt.securecloud.entity.Workspace;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WorkspaceRepository extends JpaRepository<Workspace, Long> {
    Optional<Workspace> findByWorkspaceCode(String workspaceCode);
}
