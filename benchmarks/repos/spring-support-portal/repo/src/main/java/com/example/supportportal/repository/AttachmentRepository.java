package com.example.supportportal.repository;

import com.example.supportportal.domain.Attachment;
import com.example.supportportal.domain.Ticket;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AttachmentRepository extends JpaRepository<Attachment, Long> {

    List<Attachment> findByTicketOrderByCreatedAtAsc(Ticket ticket);
}
