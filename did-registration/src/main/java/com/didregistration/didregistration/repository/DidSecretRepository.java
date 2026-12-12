package com.didregistration.didregistration.repository;

import com.didregistration.didregistration.entity.DidSecretEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface DidSecretRepository extends JpaRepository<DidSecretEntity, String> {
}
