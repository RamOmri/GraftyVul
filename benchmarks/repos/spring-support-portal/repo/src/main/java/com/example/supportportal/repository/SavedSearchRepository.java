package com.example.supportportal.repository;

import com.example.supportportal.domain.SavedSearch;
import com.example.supportportal.domain.User;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SavedSearchRepository extends JpaRepository<SavedSearch, Long> {

    List<SavedSearch> findByUserOrderByCreatedAtDesc(User user);
}
