package com.vgrt.securecloud.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "workspaces")
public class Workspace {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(length = 400)
    private String description;

    @ManyToOne(fetch = FetchType.EAGER, optional = false)
    @JoinColumn(name = "owner_id", nullable = false)
    private UserAccount owner;

    @Column(nullable = false, unique = true, length = 20)
    private String workspaceCode;

    @Column(nullable = false, length = 100)
    private String accessKeyHash;

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    protected Workspace() {}

    public Workspace(String name, String description, UserAccount owner, String workspaceCode, String accessKeyHash) {
        this.name = name;
        this.description = description;
        this.owner = owner;
        this.workspaceCode = workspaceCode;
        this.accessKeyHash = accessKeyHash;
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public UserAccount getOwner() { return owner; }
    public String getWorkspaceCode() { return workspaceCode; }
    public String getAccessKeyHash() { return accessKeyHash; }
    public void setAccessKeyHash(String accessKeyHash) { this.accessKeyHash = accessKeyHash; }
    public Instant getCreatedAt() { return createdAt; }
}
